package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type memoryLog struct{ Lines []string }

func (l *memoryLog) Emit(s string) error { l.Lines = append(l.Lines, s); return nil }
func testConfig() Config {
	return Config{Format: 2, Mode: mode, Server: "http://10.0.0.55", Username: "synthetic-user", AcID: "8", Interval: 600}
}
func eachMode(t *testing.T, fn func(*testing.T)) {
	old := mode
	defer func() { mode = old }()
	for _, name := range []string{"link2user", "link2PC"} {
		mode = name
		t.Run(name, fn)
	}
}
func TestProtocolVectors(t *testing.T) {
	body := []byte(protocolVectorsJSON)
	var vectors []struct {
		Username, Password, IP, Token, Acid string
		Expected                            map[string]string
	}
	if err := json.Unmarshal(body, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 19 {
		t.Fatal("missing vectors")
	}
	eachMode(t, func(t *testing.T) {
		for i, v := range vectors {
			actual := loginParameters(v.Username, v.Password, v.IP, v.Token, v.Acid)
			for k, want := range v.Expected {
				if k == "os" || k == "name" {
					want = "Linux"
				}
				if actual.Get(k) != want {
					t.Fatalf("vector %d field %s differs", i, k)
				}
			}
		}
	})
}
func TestCredentialRoundTripAndRandomness(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		key := []byte(strings.Repeat("k", 32))
		c := testConfig()
		password := `synthetic "password" <>&`
		sealed, err := sealConfig(c, password, key)
		if err != nil {
			t.Fatal(err)
		}
		other, err := sealConfig(c, password, key)
		if err != nil {
			t.Fatal(err)
		}
		if sealed.Nonce == other.Nonce || sealed.PasswordEncrypted == other.PasswordEncrypted {
			t.Fatal("encryption not randomized")
		}
		got, err := openConfig(sealed, key)
		if err != nil || got != password {
			t.Fatal("round trip failed")
		}
		encoded, _ := json.Marshal(sealed)
		if strings.Contains(string(encoded), password) {
			t.Fatal("plaintext password persisted")
		}
	})
}
func TestCredentialTampering(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		key := []byte(strings.Repeat("k", 32))
		sealed, err := sealConfig(testConfig(), "synthetic-password", key)
		if err != nil {
			t.Fatal(err)
		}
		changes := []func(*Config){func(c *Config) { c.Username = "different-user" }, func(c *Config) { c.Server = "http://10.0.0.56" }, func(c *Config) { c.AcID = "9" }, func(c *Config) { c.Interval = 1200 }, func(c *Config) { c.Mode = "wrong" }, func(c *Config) { c.Format = 1 }, func(c *Config) { c.Nonce = "bad" }, func(c *Config) { c.PasswordEncrypted = base64.StdEncoding.EncodeToString(make([]byte, 32)) }}
		for i, change := range changes {
			c := sealed
			change(&c)
			if _, err = openConfig(c, key); err == nil {
				t.Fatalf("tamper %d accepted", i)
			}
		}
		for _, badKey := range [][]byte{nil, []byte("short"), []byte(strings.Repeat("x", 32))} {
			if _, err = openConfig(sealed, badKey); err == nil {
				t.Fatal("wrong key accepted")
			}
		}
	})
}
func TestConfigAndIntervalValidation(t *testing.T) {
	for _, value := range []string{"", "  ", "10"} {
		got, err := parseInterval(value)
		if err != nil || got != 600 {
			t.Fatal("default interval")
		}
	}
	for _, value := range []string{"0", "-1", "1.5", "35791395", "100000000", "abc"} {
		if _, err := parseInterval(value); err == nil {
			t.Fatal("invalid interval accepted")
		}
	}
	eachMode(t, func(t *testing.T) {
		for _, server := range []string{"http://example.com", "http://user:pass@10.0.0.55", "http://10.0.0.55/?x=y", "http://10.0.0.55/#f", "ftp://10.0.0.55", "http://[::1]", "http://10.0.0.55:99999", "http://10.0.0.55:0"} {
			c := testConfig()
			c.Server = server
			if validateConfig(c) == nil {
				t.Fatalf("invalid server %s accepted", server)
			}
		}
		for _, pw := range []string{"", "bad\ninput", "非ASCII", strings.Repeat("p", 257)} {
			if validateCredentials("synthetic", pw) == nil {
				t.Fatal("invalid password accepted")
			}
		}
		c := testConfig()
		c.Interval = 61
		if validateConfig(c) == nil {
			t.Fatal("invalid interval config accepted")
		}
	})
}

type call struct {
	Path   string
	Params url.Values
	Budget time.Duration
}

func scriptedPortal(replies []response) (*Portal, *memoryLog, *[]call, *time.Time) {
	clock := time.Unix(100, 0)
	log := &memoryLog{}
	calls := []call{}
	p := newPortal(testConfig(), "synthetic-password", log, context.Background())
	p.Session = nil
	p.RouteHook = func() (string, error) { return "10.1.2.3", nil }
	p.DetectHook = func() (string, error) { return "8", nil }
	p.Now = func() time.Time { return clock }
	p.Sleep = func(d time.Duration) { clock = clock.Add(d) }
	p.RequestHook = func(path string, params url.Values, budget time.Duration) (response, error) {
		calls = append(calls, call{path, params, budget})
		if len(replies) == 0 {
			return nil, PortalError{"request_failed"}
		}
		r := replies[0]
		replies = replies[1:]
		return r, nil
	}
	return p, log, &calls, &clock
}
func challenge() response {
	return response{"error": "ok", "challenge": "0123456789abcdef0123456789abcdef01234567", "client_ip": "10.1.2.3"}
}
func online(name string) response {
	return response{"error": "ok", "user_name": name, "online_ip": "10.1.2.3"}
}
func TestOnlineIsNotCredentialVerification(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		p, _, calls, _ := scriptedPortal([]response{online("other-account")})
		if p.verify(false) != "DisconnectRequired" || len(*calls) != 1 {
			t.Fatal("online falsely verified")
		}
		p, _, calls, _ = scriptedPortal([]response{online("other-account")})
		if !p.check() || len(*calls) != 1 {
			t.Fatal("routine online issued login")
		}
	})
}
func TestLogoutUsesCurrentAccountBeforeFreshChallenge(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		p, _, calls, _ := scriptedPortal([]response{online("current-account"), {"error": "ok"}, {"error": "not_online"}, challenge(), {"error": "ok"}, online("synthetic-user")})
		if p.verify(true) != "Verified" {
			t.Fatal("valid verification failed")
		}
		if len(*calls) != 6 || (*calls)[1].Params.Get("action") != "logout" || (*calls)[1].Params.Get("username") != "current-account" || (*calls)[3].Path != "/cgi-bin/get_challenge" || (*calls)[4].Params.Get("username") != "synthetic-user" {
			t.Fatal("wrong authentication sequence")
		}
	})
}
func TestExplicitRejectionDoesNotOfferUnknown(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		for _, result := range []response{{"error": "password_error"}, {"error": "ok", "suc_msg": "already_online"}, {"error": "user_not_exist"}} {
			p, log, calls, _ := scriptedPortal([]response{{"error": "not_online"}, challenge(), result})
			if p.verify(false) != "Failed" || len(*calls) != 3 || strings.Contains(strings.Join(log.Lines, "\n"), "VERIFY_UNKNOWN") {
				t.Fatal("rejected password treated unknown")
			}
		}
		p, _, calls, _ := scriptedPortal([]response{online("current"), {"error": "logout_error"}})
		if p.verify(true) != "Failed" || len(*calls) != 2 {
			t.Fatal("failed logout ignored")
		}
		p, _, _, _ = scriptedPortal([]response{online("current"), {"error": "ok"}, online("current"), online("current"), online("current"), online("current"), online("current")})
		if p.verify(true) != "Failed" {
			t.Fatal("still online verified")
		}
	})
}
func TestConfirmationPollsAndStopsOnMatch(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		p, _, calls, clock := scriptedPortal([]response{{"error": "not_online"}, online("other"), online("synthetic-user")})
		if p.confirmation() != "Verified" || len(*calls) != 3 || clock.Sub(time.Unix(100, 0)) != 2*time.Second {
			t.Fatal("polling did not stop on match")
		}
		p, log, calls, clock := scriptedPortal([]response{{"error": "not_online"}, online("other"), {"error": "ok"}, {"error": "untrusted-password=secret"}, {"error": "E1234"}})
		if p.confirmation() != "Unknown" || len(*calls) != 5 || clock.Sub(time.Unix(100, 0)) != 5*time.Second {
			t.Fatal("five second polling bound")
		}
		output := strings.Join(log.Lines, "\n")
		if strings.Contains(output, "secret") || !strings.Contains(output, "account_mismatch") || !strings.Contains(output, "account_missing") || !strings.Contains(output, "E1234") {
			t.Fatal("unsafe or missing diagnostics")
		}
	})
}
func TestConfirmationSlowRequestConsumesDeadline(t *testing.T) {
	p, _, calls, clock := scriptedPortal(nil)
	p.RequestHook = func(path string, params url.Values, budget time.Duration) (response, error) {
		*calls = append(*calls, call{path, params, budget})
		*clock = clock.Add(budget)
		return online("synthetic-user"), nil
	}
	if p.confirmation() != "Unknown" || len(*calls) != 1 || clock.Sub(time.Unix(100, 0)) != 5*time.Second {
		t.Fatal("late result accepted")
	}
}
func TestSkipAndUnknownChoices(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		for _, answer := range []string{"", "N", "anything"} {
			p, _, calls, _ := scriptedPortal([]response{online("current")})
			if err := setupVerification(p, func(string) (string, error) { return answer, nil }); err != nil || len(*calls) != 1 {
				t.Fatal("skip did not skip")
			}
		}
		for _, answer := range []string{"Y", "y", "N", "", "anything"} {
			p, _, _, _ := scriptedPortal([]response{{"error": "not_online"}, challenge(), {"error": "ok"}, online("other"), online("other"), online("other"), online("other"), online("other")})
			err := setupVerification(p, func(string) (string, error) { return answer, nil })
			if (err == nil) != strings.EqualFold(answer, "Y") {
				t.Fatal("unknown choice mishandled")
			}
		}
	})
}
func TestHTTPDirectJSONJSONPAndRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1:1/never", 302)
			return
		}
		if r.URL.Path == "/jsonp" {
			fmt.Fprint(w, `jQuery_123({"error":"ok"});`)
			return
		}
		fmt.Fprint(w, `{"error":"not_online"}`)
	}))
	defer server.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	p := newPortal(testConfig(), "synthetic", &memoryLog{}, context.Background())
	p.Config.Server = server.URL
	p.Session = nil
	for _, path := range []string{"/normal", "/jsonp"} {
		if _, err := p.request(path, nil, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.request("/redirect", nil, time.Second); errorCode(err) != "http_302" {
		t.Fatal("redirect followed")
	}
	for _, body := range []string{"[]", "null", "bad", "jQuery([]);", "{} {}"} {
		if _, err := parseResponse([]byte(body)); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
}
func TestHTTPTimeoutsBoundHeadersAndBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/headers" {
			time.Sleep(200 * time.Millisecond)
		} else {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			time.Sleep(200 * time.Millisecond)
		}
		fmt.Fprint(w, `{"error":"ok"}`)
	}))
	defer server.Close()
	p := newPortal(testConfig(), "synthetic", &memoryLog{}, context.Background())
	p.Config.Server = server.URL
	p.Session = nil
	for _, path := range []string{"/headers", "/body"} {
		start := time.Now()
		if _, err := p.request(path, nil, 50*time.Millisecond); errorCode(err) != "request_timeout" {
			t.Fatal("missing timeout")
		}
		if time.Since(start) > 500*time.Millisecond {
			t.Fatal("timeout exceeded")
		}
	}
}
func TestHTTPResponseSizeBound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("x", 65537)) }))
	defer server.Close()
	p := newPortal(testConfig(), "synthetic", &memoryLog{}, context.Background())
	p.Config.Server = server.URL
	p.Session = nil
	if _, err := p.request("/large", nil, time.Second); err == nil {
		t.Fatal("oversize response accepted")
	}
}
func TestSessionGateAndCancellationBeforeNetwork(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++; fmt.Fprint(w, `{}`) }))
	defer server.Close()
	p := newPortal(testConfig(), "synthetic", &memoryLog{}, context.Background())
	p.Config.Server = server.URL
	p.Session = func(context.Context) bool { return false }
	if _, err := p.request("/deny", nil, time.Second); errorCode(err) != "session_inactive" {
		t.Fatal("no-session request not rejected")
	}
	p.Session = func(ctx context.Context) bool { <-ctx.Done(); return true }
	if _, err := p.request("/slow-session", nil, 10*time.Millisecond); errorCode(err) != "request_timeout" {
		t.Fatal("session budget not enforced")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.Context = ctx
	p.Session = nil
	if _, err := p.request("/cancel", nil, time.Second); errorCode(err) != "operation_cancelled" {
		t.Fatal("cancelled request sent")
	}
	if requests != 0 {
		t.Fatal("gate allowed network")
	}
}

func TestSessionIdentityClassesAndClosingState(t *testing.T) {
	for _, example := range []struct {
		uid, class, state string
		want              bool
	}{
		{"1234", "user", "active", true}, {"1234", "user", "online", true}, {"1234", "user-early", "active", true},
		{"1234", "user-light", "active", true}, {"1234", "user-early-light", "active", true},
		{"5678", "user", "active", false}, {"1234", "user", "closing", false}, {"1234", "manager", "active", false},
		{"1234", "background", "active", false}, {"1234", "greeter", "active", false}, {"1234", "user", "", false},
	} {
		p := map[string]string{"User": example.uid, "Class": example.class, "State": example.state}
		if sessionMatches("1234", p) != example.want {
			t.Fatal("incorrect login session accepted")
		}
	}
	if sessionMatches("1234", map[string]string{}) {
		t.Fatal("missing session accepted")
	}
}

type memoryStore struct {
	Files    map[string][]byte
	Perms    map[string]os.FileMode
	FailPath string
	Events   []string
}

func (s *memoryStore) Prepare(Layout) error { return nil }
func (s *memoryStore) Read(path string, _ bool, _ int64) ([]byte, error) {
	b, ok := s.Files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}
func (s *memoryStore) Write(path string, b []byte, perm os.FileMode) error {
	s.Events = append(s.Events, "write:"+path)
	if s.FailPath == path {
		s.FailPath = ""
		return errors.New("synthetic write failure")
	}
	s.Files[path] = append([]byte(nil), b...)
	s.Perms[path] = perm
	return nil
}
func (s *memoryStore) Remove(path string, _ bool, _ int64) error {
	s.Events = append(s.Events, "remove:"+path)
	delete(s.Files, path)
	return nil
}

type fakeManager struct {
	Props  map[string]string
	Events []string
	Fail   string
}

func (m *fakeManager) State(context.Context) (map[string]string, error) {
	p := map[string]string{}
	for k, v := range m.Props {
		p[k] = v
	}
	return p, nil
}
func (m *fakeManager) Run(_ context.Context, args ...string) error {
	m.Events = append(m.Events, args[0])
	if args[0] == m.Fail {
		m.Fail = ""
		return errors.New("synthetic failure")
	}
	switch args[0] {
	case "stop":
		m.Props["ActiveState"] = "inactive"
	case "start":
		m.Props["ActiveState"] = "active"
	case "enable":
		m.Props["UnitFileState"] = "enabled"
	case "disable":
		m.Props["UnitFileState"] = "disabled"
	}
	return nil
}
func (m *fakeManager) WaitActive(context.Context) error {
	if m.Props["ActiveState"] != "active" {
		return errors.New("synthetic inactive")
	}
	return nil
}
func fixture(existing bool) (Layout, *memoryStore, *fakeManager, map[string][]byte) {
	l := Layout{Unit: "litebit-net-" + mode + ".service", CodeDir: "/synthetic/code", DataDir: "/synthetic/data", UnitPath: "/synthetic/units/service", CodePath: "/synthetic/code/program", ConfigPath: "/synthetic/data/config.json", KeyPath: "/synthetic/data/credential.key", LogPath: "/synthetic/data/log"}
	s := &memoryStore{Files: map[string][]byte{}, Perms: map[string]os.FileMode{}}
	m := &fakeManager{Props: map[string]string{"LoadState": "not-found", "ActiveState": "inactive", "UnitFileState": ""}}
	if existing {
		m.Props = map[string]string{"LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled", "FragmentPath": l.UnitPath}
		s.Files[l.UnitPath] = []byte(marker() + "\nold unit")
		s.Files[l.ConfigPath] = []byte("old encrypted config")
		s.Files[l.KeyPath] = []byte(strings.Repeat("k", 32))
		s.Files[l.CodePath] = []byte("old binary")
	}
	before := map[string][]byte{}
	for k, b := range s.Files {
		before[k] = append([]byte(nil), b...)
	}
	return l, s, m, before
}
func TestInstallVerificationOrderAndRollback(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		for _, existing := range []bool{false, true} {
			for _, stage := range []string{"pass", "skip", "unknown-continue", "reject", "cancel", "write", "enable", "start", "panic"} {
				t.Run(fmt.Sprintf("%t_%s", existing, stage), func(t *testing.T) {
					l, s, m, before := fixture(existing)
					if stage == "write" {
						s.FailPath = l.ConfigPath
					}
					if stage == "start" || stage == "enable" {
						m.Fail = stage
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					verify := func(*Config) error {
						if m.Props["ActiveState"] != "inactive" || !reflect.DeepEqual(s.Files, before) {
							t.Fatal("verification did not precede writes or pause old task")
						}
						if stage == "reject" {
							return fail("synthetic rejected")
						}
						if stage == "cancel" {
							cancel()
							return fail("synthetic cancelled")
						}
						if stage == "panic" {
							panic(controlled{"synthetic failure"})
						}
						return nil
					}
					var err error
					panicked := false
					func() {
						defer func() {
							if recover() != nil {
								panicked = true
							}
						}()
						err = installConfig(ctx, l, m, s, testConfig(), "synthetic-password", []byte("new binary"), verify)
					}()
					failed := stage == "reject" || stage == "cancel" || stage == "write" || stage == "enable" || stage == "start" || stage == "panic"
					if failed {
						if err == nil && !panicked {
							t.Fatal("failure ignored")
						}
						if !reflect.DeepEqual(s.Files, before) {
							t.Fatal("files not restored")
						}
						if existing && m.Props["ActiveState"] != "active" {
							t.Fatal("old task not restarted")
						}
					} else {
						if err != nil || panicked {
							t.Fatal("installation failed")
						}
						var c Config
						if json.Unmarshal(s.Files[l.ConfigPath], &c) != nil || c.Format != 2 || c.Interval != 600 {
							t.Fatal("config not saved")
						}
						if m.Props["ActiveState"] != "active" || s.Perms[l.CodePath] != 0700 || s.Perms[l.KeyPath] != 0600 || s.Perms[l.UnitPath] != 0644 {
							t.Fatal("service or permissions wrong")
						}
					}
				})
			}
		}
	})
}
func TestLegacyConfigurationCanBeReinstalled(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		l, s, m, _ := fixture(true)
		s.Files[l.ConfigPath] = []byte(`{"format":1,"hmac":"synthetic-old","password_encrypted":"synthetic-old"}`)
		delete(s.Files, l.CodePath)
		if err := installConfig(context.Background(), l, m, s, testConfig(), "synthetic-new", []byte("new binary"), func(*Config) error { return nil }); err != nil {
			t.Fatal(err)
		}
		var c Config
		if json.Unmarshal(s.Files[l.ConfigPath], &c) != nil || c.Format != 2 {
			t.Fatal("legacy upgrade failed")
		}
	})
}
func TestForeignUnitAndMaskedUnitAreNotModified(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		for _, condition := range []string{"path", "marker", "masked"} {
			l, s, m, before := fixture(true)
			switch condition {
			case "path":
				m.Props["FragmentPath"] = "/foreign/service"
			case "marker":
				s.Files[l.UnitPath] = []byte("foreign")
				before[l.UnitPath] = []byte("foreign")
			case "masked":
				m.Props["LoadState"] = "masked"
			}
			verified := false
			err := installConfig(context.Background(), l, m, s, testConfig(), "synthetic", []byte("new"), func(*Config) error { verified = true; return nil })
			if err == nil || verified || len(m.Events) != 0 || !reflect.DeepEqual(s.Files, before) {
				t.Fatal("foreign task modified")
			}
		}
	})
}
func TestUninstallRetainsCredentials(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		l, s, m, _ := fixture(true)
		if err := uninstall(context.Background(), l, m, s); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.Files[l.UnitPath]; ok {
			t.Fatal("unit retained")
		}
		for _, path := range []string{l.ConfigPath, l.KeyPath, l.CodePath} {
			if _, ok := s.Files[path]; !ok {
				t.Fatal("runtime file removed")
			}
		}
	})
}
func TestServiceDefinitionAndQuoting(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		l, _, _, _ := fixture(false)
		text, err := serviceText(l)
		if err != nil {
			t.Fatal(err)
		}
		s := string(text)
		for _, want := range []string{marker(), "UMask=0077", "NoNewPrivileges=true", " monitor", "Restart=on-failure"} {
			if !strings.Contains(s, want) {
				t.Fatal("missing unit property")
			}
		}
		for _, bad := range []string{"python", "openssl", "synthetic-password", "enable-linger"} {
			if strings.Contains(s, bad) {
				t.Fatal("unexpected dependency or secret")
			}
		}
		if mode == "link2PC" {
			if !strings.Contains(s, "WantedBy=multi-user.target") || !strings.Contains(s, "ProtectHome=true") {
				t.Fatal("wrong system unit")
			}
		} else if !strings.Contains(s, "WantedBy=default.target") {
			t.Fatal("wrong user unit")
		}
	})
	quoted, err := unitQuote(`/home/a%$"name/program`)
	if err != nil || !strings.Contains(quoted, "%%") || !strings.Contains(quoted, "$$") {
		t.Fatal("unit expansion not escaped")
	}
	if _, err = unitQuote("bad\npath"); err == nil {
		t.Fatal("control character accepted")
	}
}
func TestDiagnosticsDoNotExposeCredentials(t *testing.T) {
	for _, code := range []string{"password=synthetic-secret", "raw\nresponse", "3120"} {
		if safeCode(code) != "unknown_status" {
			t.Fatal("unsafe code accepted")
		}
	}
	if safeIP("synthetic-password") != "unknown" || safeProperty("secret\ntext") != "unknown" {
		t.Fatal("unsafe field accepted")
	}
	if safeCode("E1234") != "E1234" {
		t.Fatal("safe code dropped")
	}
}

func TestBundledBinariesAreStaticAndMatchChecksums(t *testing.T) {
	for _, name := range []string{"link2user", "link2PC"} {
		folder := filepath.Join("..", "LiteBIT_Net_linux_"+name)
		list, err := os.ReadFile(filepath.Join(folder, "SHA256SUMS"))
		if os.IsNotExist(err) {
			t.Skip("build release binaries first")
		}
		if err != nil {
			t.Fatal(err)
		}
		checksums := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(list)), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				t.Fatal("invalid checksum list")
			}
			checksums[strings.TrimPrefix(fields[1], "*")] = fields[0]
		}
		for _, arch := range []string{"amd64", "arm64"} {
			relative := "bin/litebit_linux_" + name + "_" + arch
			path := filepath.Join(folder, filepath.FromSlash(relative))
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(body)
			if checksums[relative] != hex.EncodeToString(digest[:]) {
				t.Fatal("binary checksum differs")
			}
			file, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			want := elf.EM_X86_64
			if arch == "arm64" {
				want = elf.EM_AARCH64
			}
			if file.Machine != want || file.Class != elf.ELFCLASS64 {
				t.Fatal("wrong architecture")
			}
			for _, program := range file.Progs {
				if program.Type == elf.PT_INTERP {
					t.Fatal("dynamic loader dependency")
				}
			}
			libs, err := file.ImportedLibraries()
			if err != nil || len(libs) != 0 {
				t.Fatal("shared library dependency")
			}
			_ = file.Close()
			info, err := buildinfo.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cgoDisabled := false
			for _, setting := range info.Settings {
				if setting.Key == "CGO_ENABLED" && setting.Value == "0" {
					cgoDisabled = true
				}
			}
			// Trimpath builds intentionally omit linker flags from build metadata.
			// The retained mode-specific version marker identifies each release.
			if !bytes.Contains(body, []byte("native-v3-"+name)) || !cgoDisabled {
				t.Fatal("wrong mode or dynamic build")
			}
		}
	}
}

// Synthetic protocol reference cases; no external test-data directory is required.
const protocolVectorsJSON = `[
  {
    "username": "synthetic-user",
    "password": "P",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}c0358947e330d0c9f4ff16919329dffa",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "d87a39698a60de95e88b33125fbfa306e8e77878",
      "info": "{SRBX1}9q3S/YFgwP21D9ZV+ZfAdad9lYPwyA82RGJ1YULr4LSCCyx3VSw0k2vMDNjSYSVfYkkSQ/EVwefCMmCvu+LEcJvToE7Vl5NcJmNjapo5OEhnAqdZuh5Yl5LODvIhnNSp",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Px",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}6d0996d9cabecf7da5c14040f08288b7",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "a847b7971c3b5c497ddded0fb5436036adb69af6",
      "info": "{SRBX1}lbVYIjbwh9zDeEUbMntOCAN+momojuk/Y1Saw9lLxGbwzf7CsgbkOoNPn2GkcpXq1P1THRZY8A7/1dhLnAyQvsv+2wsGl9Ioiqz/ucHz7j+vQ04UnOaYSBUgVDS4Ok+B7ht9fv==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}cf86eaccc678ecab2edde45525ee8e94",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "e50fbb7eb74f2fb9b51ae5828836580583e71d9b",
      "info": "{SRBX1}bAY4ucurSZlr3jxgcae7AnZuw2BpPA/4Lj7mrMoyaUu81PpXvqBtOw0RQFNCunTYzcg0S6CTQSiXqXajzLcM4fXg/SLSifMQUPV7g42zRatT9a6MfRmLvOu03O6kBSIwC6t0VL==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}a38e32dd647e6e89b3ee7bc10c45b7b6",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "4bb9346b37e59fdab9d9a0c0f14b00f5e2d1e598",
      "info": "{SRBX1}b65mepRj4s9ajr/T56F9MMBTnpOew25WuYOj9ob0nFv8TWsj/Gtv14O6WFkj2j2A+dkDWgAsrtnCBlLL4fv00h8IYka/IXNBVtJLvsVm0luAvuTxlo6dyyhuQV7AsH9jUH8+n+==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}34cea7af118a2188e067492d32e4721d",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "045a02050af044dfd190051d81ab3287b86f78d3",
      "info": "{SRBX1}WF/krCoONoqsr92kE6vvcUD+0ydqYg2tP4bd6QLcWHkN7vEadddrecBVIc39Tjy+LbsgSWfaou1yS1YAGBjLfx76BltBu9d0QgLOKZyrGD2zNHQA5SyR5rEwW6wgJ2JwrU9SIL==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}52a2aebb4304743d9f269bd097175a11",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "2975a175cafc203512c2ae63138cee7b32861945",
      "info": "{SRBX1}jso0z7IuhWNarAWjaLN65CgUKsYlv7oRB30LuYDQYsmJwZ+0SEASeNuxTgYWKfE9VOD7pVVsAK+PSdFLK/7cCrS00qJNGIutQvtX05zNr7AXHGuJhzKlHeS9IPUlgOJDLKDGGcStTIb=",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}144b748bc61f25e1296a5bc531d8fd0b",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "87dedd466def5da4190cb11923d965b556367d2c",
      "info": "{SRBX1}y+R3yeL8y0RRTMsCMTcdEsU0FY8gwwW2F0zk1KIrjooVD2zXcf6eNiH3P5s3vv+V0vRn+5kEhg1NvdJuKdtVE7BodCxEj5Sdj8KP7vrkIC8tUfBFoXKIfL57iToQUARU6pqq4L3gWAH=",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}2171a76e15f0406ef56b97bbc43d17ae",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "07f7f347f0d0b974e7de852e919223f96dd98538",
      "info": "{SRBX1}2XJDhrg/Cv8Uxymjf02WwJHZNJmNYl+mTtsOX1pbIyB7SfL450rLVYRrmQUercI9boZ6M949M+2gnrOnE42u8B3XPChcuPq07M4RmXIc+8x1CcN3eunytOW1V6KpS+lOhxFuqocDnehm+/Vj2kRXw+==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}58496f45aa3b9fe488906a8b18e9f72c",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "3659420634659c21d314cc7d7598381094367f86",
      "info": "{SRBX1}dbSwSoMZVoyp2CsHk7/pPrF/CdT8xUT4hVLkTntrJS4j2wpgBGWtter65rOrC7YSZK7xGxtTz/hRzfQml0tnLOfBLRoCJU+cmtoCU96pViYuEfPlltxuEriPVgiLvPFHSZaGiZTlFQD8DWMT0kWjuL==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}300900602834359791dfbc81c16703b4",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "37b03fedc6ac1bb56c28ac0feecc0829b952ca61",
      "info": "{SRBX1}rH+ysmM+nuITt/Z967+DWWFqkc5r6SzkfeObox9lGPBhYnpNNbhHV8P0XN9PgOGlCQru5lK/JMWcbbBMgx2CZceebWRZ6DjApAx5NBSKpCi2k1FR045Ak1q0H9AAkBwM8ZYvg7Jddc6LLJvxzcISfDO1oq9P+78zsVnGVfu7xHv=",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}8252e0afd80d944d88824adbcc6ce7f6",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "30d85f29468be7ba1e3cc31e3ee4d9974778ab62",
      "info": "{SRBX1}rzfS4pAdF8wNjCS0i3rEyy7ETFBPKxm/NUxf7cVWc0bpi4gvSvOvDs9SlYRUua/Hc34iqOTDcpKZFmAIfN6WAqnu44bMvHrwZaDwDZ7RYL0H1YeTNsCLa1njG8ZwYnUpqKcjcsFdIBEJ8ToB0UBNfgSMPUK+khjErSkHFHnijT9=",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}8275e13e36f22189cfbfe234a3d902c5",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "455aec762eab6f7aa96f2953fc79ed9aec78142e",
      "info": "{SRBX1}NXYbxGafnghKFt2lU5Q35cNtGesnnj5K/Z0Kk7LVRSJuD5b3QW7nXbjtJD5CwfZf2O8DFYSz9K/UIfxKeDyO/5XM86vip/lD3k+y/89AO8OL0rfrcZT6zy2arq8fpCRMIn5UJ+bfOtRrHSVwDQ7wnhQl2O16T/DBQAK+YwV35Qv9YGbY/pmxqAJwZZ2uu5xiXSUFGUP7QviNQygI1w3nPv==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}361a02d0f48dcc1c65ad3bc1cab8cb0c",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "d86f370d49b503e450156acb63ba0e6ff42f6e85",
      "info": "{SRBX1}D8Ld2dJlvz7CkrnBbXb/DgFW95XGjNEMTbtCGDMsjrtkgoUAyOag9QrB3JT4FuuoDTPaVNYNrFVg+KTZVCbXbprFVNJMBMdC/g87HUWrtt9FPAzJ7lrEL1N3HoJFKvVgkBQ7rBcOHW5qTUFFrIrcnqDWGEZISqqRQPCQOttAZj3ymdTLg6/PPmtoqVUK7zZOjs7+A4MDOs8gnFLcwUZfhS==",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}919e5fe4466c03d703592d23e16ba7b6",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "04abafe900c3a48a8ebbb7f15b58335d29bc1b12",
      "info": "{SRBX1}zbgY5Dx7irkW+G74iEy60kG49+03SKmC2TGq7WE1kQO6k6jLWG8ThSUXbS5TXVxjVOeQ/Vwud7hdAKJaxeblkcvmf12cslovkd1Wvli0F4DoVjhvpMwueaTbE5nl9qL0lktzHk8ASuPY6HUk1ygduTyIzh1t9Q/Sqlvg7s+7w7oeK6fPuyKW5n4Y/1B4AHEn4XNIpI88QKVATuvyYRF9UJYAg6pY9Y8eVZPlaUD+FVe/8G2KzwOyl2sRq9nq6h19e8+S819/Y8OHG/NN7S8dvG2pUlhS1U+YG3MunJ0zkHZ=",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic-user",
    "password": "Pxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef0123456789abcdef01234567",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic-user",
      "password": "{MD5}335992a1435d8028e45246bc0122c020",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "7629909a074784ad8aeaeeb14de3bf15a3b38690",
      "info": "{SRBX1}xHdZcr09Vpr9ai/9rLzByjz0NSY55bVcll/2xqULYYCxw4ccJCDOyYJwrK4HlazPb8+zlfwWDzipFOxA4fLdZj+LveCKMhufKQJjdt3sbW1Wq5hKIjacXFaUgcCPxyy3YFAiUCdT80pmRRMYfqS41Yo+HSqk7Ev0WlnxzPV7NX/Ob08qylP0xRh7uhQbUC50VYvCE6YKV6I6Or7X2C5tv2HyiNUUiNiUcvzOac5NDDxaT9h4kOMkiOvrbFxr6FMv1J1JjbqIQSWB/PRt+4rw6HatFBCY8O0ejp4Nt5DtriS=",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic \" user",
    "password": "synthetic\\password",
    "ip": "10.1.2.3",
    "token": "",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic \" user",
      "password": "{MD5}ed2331703e9aba7a412cec258027323a",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "c1ce8fc60a51f595f00b104a8d814a2d652a0e80",
      "info": "{SRBX1}D+/+r1yLk0MziTRU0rY0Hen15FujwGP9hvS2R0hrBgv9/hpgY11Vldc6fwonXi7wAHpyVFYjX0Ij9aFssvWu1JlkTuw9xaZxE1ZOdPboC2p8RyYXzk92SuaqinnTjxX1MRj1fr7oLiZjNC6zfpAj0aMeNMlg/jfw",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic \" user",
    "password": "synthetic\\password",
    "ip": "10.1.2.3",
    "token": "a",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic \" user",
      "password": "{MD5}c97f677b8f364a650f0b3e3829259068",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "4314848c55ab02c9cc5722fcec4f495c53371daf",
      "info": "{SRBX1}QBT+pPgFgEMLirnZAFd/lKmGv2LXuMIKTSVnd9WL3VKLZJYANPMKbX/q4Tnc/Dwq3ALJym4Do/VGO6Wm0sVLT1Vhq83JjODJr5KaLRYNoBwNnwO7JmB79TZXfyMMAj2CbwZZHdH6P+LFgoWSDN+ABBHbs+KsMG25",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic \" user",
    "password": "synthetic\\password",
    "ip": "10.1.2.3",
    "token": "abcde",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic \" user",
      "password": "{MD5}350adccb818e8dfc40d2024d7c32cda7",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "e07387cb4a8c016d1eacaf67cefe04ae3505caee",
      "info": "{SRBX1}2v8xpv/r9hHEe1cNwMl3LIQlTKA5IqKyjZ4+xqVMO+M1Y6xhAI/9/l6ANjWEv6g7S0be4aQrUq1C2on4cr8TUD/aKdb9kuNeI5OsVCCzgA4tIbwmp+GtUGBK6YFOp5Bp+B+ACYvOdiD6zTrIftzm7DZ7tYEMoOhp",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  },
  {
    "username": "synthetic \" user",
    "password": "synthetic\\password",
    "ip": "10.1.2.3",
    "token": "0123456789abcdef",
    "acid": "8",
    "expected": {
      "action": "login",
      "username": "synthetic \" user",
      "password": "{MD5}0d3a0c0432a0953b86aaeef9c1163de3",
      "ac_id": "8",
      "ip": "10.1.2.3",
      "chksum": "2c75b9f8ba27d916b5f1a45aa99e2ab35cc89f04",
      "info": "{SRBX1}sqHv8FLyu+SE6NeHm1Q8WCQ1K+ZcPndccQsMSFFxogfzntqngxmmAI6SZFGZ+LZhCuMIXkYnG6N5OZr6Icvqn5qSob9qxtGbVdheaSyw0ivp8SY2x6MhOIBKVF+dzPj+TPBF32rzvkbt5iLCn5Xp/L77imAjBow3",
      "n": "200",
      "type": "1",
      "os": "Windows 10",
      "name": "Windows",
      "double_stack": "0",
      "ignore": "2"
    }
  }
]
`

func fixtureNetwork() Network {
	return Network{Name: "enp2s0", Index: 2, Address: "10.1.2.3", Mask: "255.255.255.0", Gateway: "10.1.2.1", Hardware: "02:00:00:00:00:01", Metric: 100}
}

func TestPhysicalNetworkOrderingAndStableKeys(t *testing.T) {
	for _, name := range []string{"lo", "tun0", "tap9", "EternalTunnel", "MetaTunnel", "wg0", "tailscale0", "docker0", "veth0", "virbr0"} {
		if !virtualName(name) {
			t.Fatalf("virtual interface accepted: %s", name)
		}
	}
	for _, name := range []string{"eth0", "enp2s0", "wlan0", "wlp3s0"} {
		if virtualName(name) {
			t.Fatalf("physical name rejected: %s", name)
		}
	}
	wired := fixtureNetwork()
	wifi := wired
	wifi.Name = "wlp3s0"
	wifi.Wireless = true
	all := []Network{wifi, wired}
	sortNetworks(all, "http://10.0.0.55")
	if all[0].Name != wired.Name {
		t.Fatal("physical ordering")
	}
	key := wired.key("http://10.0.0.55")
	changed := wired
	changed.Index = 999
	changed.Address = "10.1.2.99"
	if changed.key("http://10.0.0.55") != key {
		t.Fatal("TUN/interface-index or DHCP host changes invalidate the network cache")
	}
	if wifi.key("http://10.0.0.55") == key {
		t.Fatal("Wi-Fi shares wired cache")
	}
	for _, change := range []func(*Network){func(n *Network) { n.Gateway = "10.1.2.254" }, func(n *Network) { n.Address = "10.2.3.4" }, func(n *Network) { n.Mask = "255.255.0.0" }} {
		n := wired
		change(&n)
		if n.key("http://10.0.0.55") == key {
			t.Fatal("different network shares cache")
		}
	}
	if routeIPv4("0102010A") != "10.1.2.1" {
		t.Fatal("gateway byte order")
	}
}

func TestPortalOnlyAcIDDiscovery(t *testing.T) {
	for _, kind := range []string{"redirect", "js", "meta", "hidden", "conflict", "external", "cgi", "cycle", "invalid"} {
		t.Run(kind, func(t *testing.T) {
			requests := []string{}
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.URL.Path)
				if !strings.Contains(r.Header.Get("Cache-Control"), "no-store") {
					t.Error("cacheable portal request")
				}
				if r.URL.Path != "/" {
					if r.URL.Path == "/index_1.html" {
						http.Redirect(w, r, "/srun_portal_pc?ac_id=8&theme=bit", 302)
						return
					}
					t.Error("unexpected portal path")
					return
				}
				switch kind {
				case "redirect":
					http.Redirect(w, r, "/index_1.html", 302)
				case "js":
					fmt.Fprint(w, `<script>window.location.href='/srun_portal_success?ac_id=8&theme=bit';</script>`)
				case "meta":
					fmt.Fprint(w, `<meta http-equiv="refresh" content="0; url=/srun_portal_pc?ac_id=8&amp;theme=bit">`)
				case "hidden":
					fmt.Fprint(w, `<input value="8" name="ac_id" type="hidden">`)
				case "conflict":
					fmt.Fprint(w, `<input value="1" name="ac_id" type="hidden"><input type="hidden" name="ac_id" value="8">`)
				case "external":
					http.Redirect(w, r, "http://127.0.0.1:1/srun_portal_pc?ac_id=1", 302)
				case "cgi":
					http.Redirect(w, r, "/cgi-bin/srun_portal?action=logout&ac_id=1", 302)
				case "cycle":
					http.Redirect(w, r, "/", 302)
				case "invalid":
					http.Redirect(w, r, "/srun_portal_pc?ac_id=0", 302)
				}
			}))
			defer s.Close()
			p := newPortal(testConfig(), "synthetic", &memoryLog{}, context.Background())
			p.Config.Server = s.URL
			p.Session = nil
			id, e := p.detectAcID()
			success := kind == "redirect" || kind == "js" || kind == "meta" || kind == "hidden"
			if success && (e != nil || id != "8") {
				t.Fatalf("detection %q %v", id, e)
			}
			if !success && (e == nil || id != "") {
				t.Fatal("unsafe or ambiguous discovery accepted")
			}
			if len(requests) > 5 {
				t.Fatal("unbounded redirect loop")
			}
		})
	}
}

func TestAcIDResolutionPrecedenceAndNetworkChanges(t *testing.T) {
	p, _, _, _ := scriptedPortal(nil)
	n := fixtureNetwork()
	cache := map[string]string{n.key(p.Config.Server): "8"}
	detected := "1"
	p.DetectHook = func() (string, error) { copy := n; p.Network = &copy; return detected, nil }
	p.CacheRead = func(key string) string { return cache[key] }
	p.resolveAcID()
	if p.Config.AcID != "1" || p.FallbackPending {
		t.Fatal("homepage did not override cache")
	}
	detected = ""
	p.resolveAcID()
	if p.Config.AcID != "8" || p.FallbackPending {
		t.Fatal("verified cache missed")
	}
	n.Name = "wlp3s0"
	n.Wireless = true
	p.resolveAcID()
	if !p.FallbackPending {
		t.Fatal("old wired ID reused on Wi-Fi")
	}
	p.Config.AcID = "23"
	p.Config.AcIDMode = "manual"
	p.Config.AcIDNetworkKey = p.networkKey()
	p.resolveAcID()
	if p.FallbackPending || p.Config.AcID != "23" {
		t.Fatal("same-network manual value lost")
	}
	n.Gateway = "10.1.2.254"
	p.resolveAcID()
	if !p.FallbackPending {
		t.Fatal("manual value leaked to a different network")
	}
	p.DetectHook = func() (string, error) { return "", PortalError{"ac_id_conflict"} }
	p.resolveAcID()
	if !p.FallbackPending {
		t.Fatal("conflicting portal hidden by stale cache")
	}
}

func TestCandidatesFreshChallengesAndVerifiedCache(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		p, _, calls, _ := scriptedPortal([]response{{"error": "not_online"}, challenge(), {"error": "login_error", "ecode": "E2620"}, {"error": "not_online"}, {"error": "ok", "client_ip": "10.1.2.99", "challenge": "old-wrong-ip"}, {"error": "ok", "client_ip": "10.1.2.99", "challenge": "fresh-for-new-ip"}, {"error": "ok"}, online("synthetic-user")})
		n := fixtureNetwork()
		p.DetectHook = func() (string, error) { p.Network = &n; return "", nil }
		cache := map[string]string{}
		p.CacheWrite = func(k, id string) error { cache[k] = id; return nil }
		if p.verify(false) != "Verified" {
			t.Fatal("candidate 8 did not recover")
		}
		if len(*calls) != 8 || (*calls)[2].Params.Get("ac_id") != "1" || (*calls)[6].Params.Get("ac_id") != "8" {
			t.Fatal("wrong bounded candidate sequence")
		}
		if (*calls)[5].Params.Get("ip") != "10.1.2.99" {
			t.Fatal("challenge not aligned")
		}
		want := loginParameters(p.Config.Username, p.Password, "10.1.2.99", "fresh-for-new-ip", "8")
		if !reflect.DeepEqual((*calls)[6].Params, want) {
			t.Fatal("login retained old challenge or old IP")
		}
		if len(cache) != 1 || cache[n.key(p.Config.Server)] != "8" {
			t.Fatal("unconfirmed or wrong candidate cached")
		}
	})
}

func TestCandidateCredentialRejectionAndUnknownStop(t *testing.T) {
	for _, ecode := range []string{"E2531", "E2553", "E2606", "E5992", "password_error", "user_not_exist"} {
		p, _, calls, _ := scriptedPortal([]response{{"error": "not_online"}, challenge(), {"error": "login_error", "ecode": ecode}})
		p.DetectHook = func() (string, error) { return "", nil }
		if p.verify(false) != "Failed" || len(*calls) != 3 {
			t.Fatalf("credential error retried: %s", ecode)
		}
	}
	p, _, calls, _ := scriptedPortal([]response{{"error": "not_online"}, challenge(), {"error": "ok"}, {"error": "not_online"}, {"error": "not_online"}, {"error": "not_online"}, {"error": "not_online"}, {"error": "not_online"}})
	p.DetectHook = func() (string, error) { return "", nil }
	p.CacheWrite = func(string, string) error { t.Fatal("unknown result cached"); return nil }
	if p.verify(false) != "Unknown" || len(*calls) != 8 || p.Config.AcID != "1" {
		t.Fatal("unknown result caused another login")
	}
}

func TestSkipAndManualAcIDWithoutAuthentication(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		p, _, calls, _ := scriptedPortal([]response{online("current")})
		p.DetectHook = func() (string, error) { return "", nil }
		answers := []string{"N", "23"}
		read := func(string) (string, error) {
			if len(answers) == 0 {
				t.Fatal("unexpected prompt")
			}
			s := answers[0]
			answers = answers[1:]
			return s, nil
		}
		if setupVerification(p, read) != nil || len(*calls) != 1 || p.Config.AcID != "23" || p.Config.AcIDMode != "manual" {
			t.Fatal("skip submitted credentials or lost manual entry")
		}
	})
}

func TestManualEntryAfterBothCandidatesFail(t *testing.T) {
	p, _, calls, _ := scriptedPortal([]response{{"error": "not_online"}, challenge(), {"error": "E2620"}, {"error": "not_online"}, challenge(), {"error": "E2620"}, {"error": "not_online"}, challenge(), {"error": "ok"}, online("synthetic-user")})
	p.DetectHook = func() (string, error) { return "", nil }
	if setupVerification(p, func(string) (string, error) { return "23", nil }) != nil || len(*calls) != 10 || (*calls)[8].Params.Get("ac_id") != "23" {
		t.Fatal("manual retry did not follow both candidates")
	}
}

func TestBackgroundReevaluatesNetworkAndNeverPrompts(t *testing.T) {
	p, _, _, _ := scriptedPortal(nil)
	n := fixtureNetwork()
	detected := "8"
	p.DetectHook = func() (string, error) { copy := n; p.Network = &copy; return detected, nil }
	ids := []string{}
	cache := map[string]string{}
	p.CacheWrite = func(k, id string) error { cache[k] = id; return nil }
	onlineNow := false
	p.RequestHook = func(path string, q url.Values, _ time.Duration) (response, error) {
		switch path {
		case "/cgi-bin/rad_user_info":
			if onlineNow {
				return online(p.Config.Username), nil
			}
			return response{"error": "not_online"}, nil
		case "/cgi-bin/get_challenge":
			return challenge(), nil
		case "/cgi-bin/srun_portal":
			ids = append(ids, q.Get("ac_id"))
			onlineNow = true
			return response{"error": "ok"}, nil
		}
		return nil, PortalError{"request_failed"}
	}
	if !p.check() {
		t.Fatal("wired login failed")
	}
	onlineNow = false
	n.Name = "wlp3s0"
	n.Wireless = true
	detected = "1"
	if !p.check() {
		t.Fatal("Wi-Fi login failed")
	}
	if !reflect.DeepEqual(ids, []string{"8", "1"}) || len(cache) != 2 {
		t.Fatal("network not reevaluated per cycle")
	}
	// A routine online check never calls ac_id discovery or authentication.
	p.DetectHook = func() (string, error) { t.Fatal("online check probed ac_id"); return "", nil }
	if !p.check() || len(ids) != 2 {
		t.Fatal("routine online check logged in")
	}
}

func TestLegacyAADAndResolvedInstallConfig(t *testing.T) {
	eachMode(t, func(t *testing.T) {
		c := testConfig()
		old := fmt.Sprintf(`{"format":2,"mode":%q,"server":"http://10.0.0.55","username":"synthetic-user","ac_id":"8","check_interval_seconds":600,"password_encrypted":"","nonce":""}`, mode)
		if !bytes.Equal(configAAD(c), []byte(old)) {
			t.Fatal("old encrypted credentials became unreadable")
		}
		l, s, m, _ := fixture(false)
		err := installConfig(context.Background(), l, m, s, c, "synthetic-password", []byte("synthetic binary"), func(resolved *Config) error {
			resolved.AcID = "23"
			resolved.AcIDMode = "manual"
			resolved.AcIDNetworkKey = fixtureNetwork().key(c.Server)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		var saved Config
		if json.Unmarshal(s.Files[l.ConfigPath], &saved) != nil || saved.AcID != "23" || saved.AcIDMode != "manual" {
			t.Fatal("installer saved stale pre-verification ac_id")
		}
		if pw, e := openConfig(saved, s.Files[l.KeyPath]); e != nil || pw != "synthetic-password" {
			t.Fatal("resolved config was not encrypted correctly")
		}
	})
}

func TestAcIDBoundsAndSafeNumericStatuses(t *testing.T) {
	for _, s := range []string{"1", "8", "23", "2147483647"} {
		if !validAcID(s) {
			t.Fatal("valid ID rejected")
		}
	}
	for _, s := range []string{"", "0", "-1", "1.5", "2147483648", "99999999999", "8&action=logout"} {
		if validAcID(s) {
			t.Fatal("invalid ID accepted")
		}
	}
	if (response{"ecode": float64(0)}).text("ecode") != "0" {
		t.Fatal("numeric portal status lost")
	}
	if safeCode("0") != "0" {
		t.Fatal("non-sensitive numeric status lost")
	}
	p, _, calls, _ := scriptedPortal([]response{{"error": "not_online"}, challenge(), {"error": "password_error", "ecode": float64(0), "res": "E2620"}})
	p.DetectHook = func() (string, error) { return "", nil }
	if p.verify(false) != "Failed" || len(*calls) != 3 || p.LastCode != "password_error" {
		t.Fatal("generic status hid a terminal credential error")
	}
}
