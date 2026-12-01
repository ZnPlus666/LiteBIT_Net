package main

import (
	"encoding/json"
	"html"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func validAcID(s string) bool {
	if !regexp.MustCompile(`^[0-9]{1,10}$`).MatchString(s) {
		return false
	}
	n, e := strconv.ParseUint(s, 10, 31)
	return e == nil && n > 0
}

func acIDFromURL(u *url.URL) (string, error) {
	values := u.Query()["ac_id"]
	id := ""
	for _, v := range values {
		if !validAcID(v) {
			return "", PortalError{"ac_id_invalid"}
		}
		if id != "" && id != v {
			return "", PortalError{"ac_id_conflict"}
		}
		id = v
	}
	return id, nil
}

// Restrict discovery to the configured portal and static portal pages. Never
// follow a redirect to an auth CGI, external host or credential-bearing URL.
func trustedPortalPage(base, current *url.URL, raw string) (*url.URL, error) {
	r, e := url.Parse(html.UnescapeString(strings.TrimSpace(raw)))
	if e != nil {
		return nil, PortalError{"untrusted_redirect"}
	}
	u := current.ResolveReference(r)
	if u.Scheme != base.Scheme || u.Host != base.Host || u.User != nil {
		return nil, PortalError{"untrusted_redirect"}
	}
	if u.Path != "/" && u.Path != "" && !regexp.MustCompile(`^/(?:index(?:_[0-9]+)?\.html|srun_portal_(?:pc|phone|success))$`).MatchString(u.Path) {
		return nil, PortalError{"untrusted_redirect"}
	}
	for k := range u.Query() {
		if k != "ac_id" && k != "theme" && k != "srun_wait" && k != "_" {
			return nil, PortalError{"untrusted_redirect"}
		}
	}
	return u, nil
}

func (p *Portal) detectAcID() (string, error) {
	if p.DetectHook != nil {
		return p.DetectHook()
	}
	base, e := url.Parse(p.Config.Server)
	if e != nil {
		return "", PortalError{"request_failed"}
	}
	u := *base
	u.Path = strings.TrimRight(u.Path, "/") + "/"
	deadline := time.Now().Add(6 * time.Second)
	for hop := 0; hop < 5; hop++ {
		id, e := acIDFromURL(&u)
		if e != nil || id != "" {
			return id, e
		}
		budget := time.Until(deadline)
		if budget <= 0 {
			return "", PortalError{"request_timeout"}
		}
		r, e := p.fetch(u.String(), budget)
		if e != nil {
			return "", e
		}
		if r.Status >= 300 && r.Status < 400 {
			next, e := trustedPortalPage(base, &u, r.Header.Get("Location"))
			if e != nil {
				return "", e
			}
			if r.Header.Get("Location") == "" {
				return "", nil
			}
			u = *next
			continue
		}
		if r.Status != 200 {
			return "", PortalError{"http_" + strconv.Itoa(r.Status)}
		}
		body := html.UnescapeString(string(r.Body))
		// Read only hidden ac_id fields, not arbitrary numbers in page scripts.
		found := ""
		for _, tag := range regexp.MustCompile(`(?is)<input\b[^>]*>`).FindAllString(body, -1) {
			attrs := map[string]string{}
			for _, a := range regexp.MustCompile(`(?i)(name|id|value|type)\s*=\s*["']([^"']*)["']`).FindAllStringSubmatch(tag, -1) {
				attrs[strings.ToLower(a[1])] = a[2]
			}
			if (attrs["name"] == "ac_id" || attrs["id"] == "ac_id") && strings.EqualFold(attrs["type"], "hidden") {
				if !validAcID(attrs["value"]) {
					return "", PortalError{"ac_id_invalid"}
				}
				if found != "" && found != attrs["value"] {
					return "", PortalError{"ac_id_conflict"}
				}
				found = attrs["value"]
			}
		}
		if found != "" {
			return found, nil
		}
		var redirects []string
		for _, match := range regexp.MustCompile(`(?i)(?:window\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|(?:window\.)?location\.replace\(\s*["']([^"']+)["']`).FindAllStringSubmatch(body, -1) {
			if match[1] != "" {
				redirects = append(redirects, match[1])
			} else {
				redirects = append(redirects, match[2])
			}
		}
		for _, tag := range regexp.MustCompile(`(?is)<meta\b[^>]*>`).FindAllString(body, -1) {
			if !regexp.MustCompile(`(?i)http-equiv\s*=\s*["']refresh["']`).MatchString(tag) {
				continue
			}
			if m := regexp.MustCompile(`(?i)content\s*=\s*["'][^"']*?url\s*=\s*([^"']+)["']`).FindStringSubmatch(tag); m != nil {
				redirects = append(redirects, m[1])
			}
		}
		if len(redirects) == 0 {
			return "", nil
		}
		next, e := trustedPortalPage(base, &u, redirects[0])
		if e != nil {
			return "", e
		}
		for _, raw := range redirects[1:] {
			other, e := trustedPortalPage(base, &u, raw)
			if e != nil || other.String() != next.String() {
				return "", PortalError{"ac_id_conflict"}
			}
		}
		u = *next
	}
	return "", PortalError{"redirect_limit"}
}

type acIDCache struct {
	Format  int               `json:"format"`
	Entries map[string]string `json:"entries"`
}

func (p *Portal) networkKey() string {
	if p.Network == nil {
		return ""
	}
	return p.Network.key(p.Config.Server)
}
func (p *Portal) cachedAcID(key string) string {
	if key == "" {
		return ""
	}
	if p.CacheRead != nil {
		return p.CacheRead(key)
	}
	if p.CachePath == "" {
		return ""
	}
	body, e := readManaged(p.CachePath, true, 65536)
	if e != nil {
		return ""
	}
	var c acIDCache
	if json.Unmarshal(body, &c) != nil || c.Format != 1 || len(c.Entries) > 64 {
		return ""
	}
	id := c.Entries[key]
	if validAcID(id) {
		return id
	}
	return ""
}
func (p *Portal) rememberAcID() {
	key := p.networkKey()
	if key == "" || !validAcID(p.Config.AcID) {
		return
	}
	p.Config.AcIDNetworkKey = key
	if p.CacheWrite != nil {
		if p.CacheWrite(key, p.Config.AcID) != nil {
			p.emit("AC_ID_CACHE_FAILED 参数缓存保存失败。 / Failed to save the parameter cache.")
		}
		return
	}
	if p.CachePath == "" {
		return
	}
	c := acIDCache{Format: 1, Entries: map[string]string{}}
	body, e := readManaged(p.CachePath, true, 65536)
	if e == nil {
		if json.Unmarshal(body, &c) != nil || c.Format != 1 || c.Entries == nil || len(c.Entries) > 64 {
			c = acIDCache{Format: 1, Entries: map[string]string{}}
		}
	} else if !os.IsNotExist(e) {
		p.emit("AC_ID_CACHE_FAILED 参数缓存保存失败。 / Failed to save the parameter cache.")
		return
	}
	if len(c.Entries) >= 64 {
		if _, ok := c.Entries[key]; !ok {
			c.Entries = map[string]string{}
		}
	}
	c.Entries[key] = p.Config.AcID
	body, _ = json.MarshalIndent(c, "", "  ")
	if atomicWrite(p.CachePath, append(body, '\n'), 0600) != nil {
		p.emit("AC_ID_CACHE_FAILED 参数缓存保存失败。 / Failed to save the parameter cache.")
	}
}

func (p *Portal) resolveAcID() {
	p.FallbackPending = false
	id, err := p.detectAcID()
	key := p.networkKey()
	if id != "" && err == nil {
		p.Config.AcID = id
		p.Config.AcIDMode = "auto"
		p.Config.AcIDNetworkKey = key
		return
	}
	// Explicitly conflicting/invalid portal values must not be hidden by cache.
	conflict := errorCode(err) == "ac_id_conflict" || errorCode(err) == "ac_id_invalid"
	if !conflict {
		if id = p.cachedAcID(key); validAcID(id) {
			p.Config.AcID = id
			p.Config.AcIDMode = "auto"
			p.Config.AcIDNetworkKey = key
			return
		}
		if p.Config.AcIDMode == "manual" && key != "" && key == p.Config.AcIDNetworkKey && validAcID(p.Config.AcID) {
			return
		}
	}
	p.FallbackPending = true
	p.Config.AcID = "1"
	p.Config.AcIDMode = "auto"
	p.Config.AcIDNetworkKey = key
}

func terminalCredentialCode(s string) bool {
	switch s {
	case "E2531", "E2553", "E2606", "E5992", "password_error", "user_not_exist", "PasswordError", "UserNotExist":
		return true
	}
	return false
}

func (p *Portal) withAcID(attempt func() string) string {
	if !p.FallbackPending {
		r := attempt()
		if r == "Verified" {
			p.rememberAcID()
		}
		return r
	}
	for _, id := range []string{"1", "8"} {
		p.Config.AcID = id
		p.LastCode = ""
		r := attempt()
		if r == "Verified" {
			p.FallbackPending = false
			p.rememberAcID()
			return r
		}
		if r != "Failed" || terminalCredentialCode(p.LastCode) || p.Context.Err() != nil {
			return r
		}
	}
	return "AcIDRequired"
}

func (p *Portal) manualAcID(read func(string) (string, error)) error {
	for {
		s, e := read("无法自动识别 ac_id，请输入 ac_id / Cannot detect ac_id automatically; enter ac_id: ")
		if e != nil {
			return e
		}
		s = strings.TrimSpace(s)
		if !validAcID(s) {
			p.emit("AC_ID_INVALID 请输入有效的 ac_id。 / Enter a valid ac_id.")
			continue
		}
		p.Config.AcID = s
		p.Config.AcIDMode = "manual"
		p.Config.AcIDNetworkKey = p.networkKey()
		p.FallbackPending = false
		return nil
	}
}
