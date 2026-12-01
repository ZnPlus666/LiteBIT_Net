package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type page struct {
	Status int
	Header http.Header
	Body   []byte
}

func (p *Portal) fetch(target string, budget time.Duration) (page, error) {
	ctx, cancel := context.WithTimeout(p.Context, budget)
	defer cancel()
	if p.Context.Err() != nil {
		return page{}, PortalError{"operation_cancelled"}
	}
	if p.Session != nil && !p.Session(ctx) {
		if ctx.Err() != nil {
			return page{}, PortalError{"request_timeout"}
		}
		return page{}, PortalError{"session_inactive"}
	}
	if ctx.Err() != nil {
		return page{}, PortalError{"request_timeout"}
	}
	u, err := url.Parse(target)
	base, _ := url.Parse(p.Config.Server)
	if err != nil || u.Scheme != base.Scheme || u.Host != base.Host || u.User != nil {
		return page{}, PortalError{"untrusted_redirect"}
	}
	choices := []*Network{p.Network}
	if p.Network == nil && !net.ParseIP(u.Hostname()).IsLoopback() {
		var all []Network
		var e error
		if p.NetworksHook != nil {
			all, e = p.NetworksHook()
		} else {
			all, e = physicalNetworks()
		}
		if e != nil {
			return page{}, e
		}
		sortNetworks(all, p.Config.Server)
		choices = nil
		for i := range all {
			choices = append(choices, &all[i])
		}
	}
	var last error = PortalError{"physical_network_unavailable"}
	for i, n := range choices {
		if ctx.Err() != nil {
			break
		}
		// Only the first read-only request selects a connection; auth stays on it.
		attemptBudget := budget
		if len(choices) > 1 {
			attemptBudget = budget / time.Duration(len(choices))
			if attemptBudget > 3*time.Second {
				attemptBudget = 3 * time.Second
			}
		}
		attempt, c := context.WithTimeout(ctx, attemptBudget)
		req, e := http.NewRequestWithContext(attempt, http.MethodGet, target, nil)
		if e != nil {
			c()
			return page{}, PortalError{"request_failed"}
		}
		req.Header.Set("User-Agent", "LiteBIT_Net/Linux")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req.Header.Set("Cache-Control", "no-cache, no-store")
		req.Header.Set("Pragma", "no-cache")
		req.Header.Set("Referer", p.Config.Server+"/srun_portal_pc?ac_id="+p.Config.AcID+"&theme=bit")
		transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: networkDialer(n, attemptBudget).DialContext, ResponseHeaderTimeout: attemptBudget, MaxResponseHeaderBytes: 65536}
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, e := client.Do(req)
		if e == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 65537))
			resp.Body.Close()
			if readErr == nil && len(body) <= 65536 && attempt.Err() == nil {
				if p.Network == nil && n != nil {
					selected := *n
					p.Network = &selected
				}
				transport.CloseIdleConnections()
				c()
				return page{resp.StatusCode, resp.Header, body}, nil
			}
			e = PortalError{"request_failed"}
		}
		var pe PortalError
		last = PortalError{"request_failed"}
		if errors.As(e, &pe) {
			last = pe
		}
		if attempt.Err() != nil {
			last = PortalError{"request_timeout"}
		}
		transport.CloseIdleConnections()
		c()
		// No adapter changes after any authentication has started.
		if p.Network != nil || i == len(choices)-1 {
			break
		}
	}
	if p.Context.Err() != nil {
		return page{}, PortalError{"operation_cancelled"}
	}
	if ctx.Err() != nil {
		return page{}, PortalError{"request_timeout"}
	}
	return page{}, last
}

func (p *Portal) request(path string, params url.Values, budget time.Duration) (response, error) {
	if p.RequestHook != nil {
		return p.RequestHook(path, params, budget)
	}
	u, err := url.Parse(p.Config.Server)
	if err != nil {
		return nil, PortalError{"request_failed"}
	}
	q := url.Values{}
	for k, v := range params {
		q[k] = append([]string(nil), v...)
	}
	p.Nonce++
	stamp := strconv.FormatInt(p.Now().UnixMilli(), 10) + "_" + strconv.FormatUint(p.Nonce, 10)
	q.Set("callback", "jQuery_litebit_"+stamp)
	q.Set("_", stamp)
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawQuery = q.Encode()
	r, e := p.fetch(u.String(), budget)
	if e != nil {
		return nil, e
	}
	if r.Status != 200 {
		return nil, PortalError{"http_" + strconv.Itoa(r.Status)}
	}
	return parseResponse(r.Body)
}
