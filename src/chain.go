package main

// Following redirects. Each domain is opened as https:// and http:// at the
// same time (a site can behave differently on each). Every redirect is
// followed (HTTP 301/302/303/307/308, the Refresh header, <meta> refresh and
// simple JavaScript redirects) up to -hops times, and every redirect target
// is compared with the paths from urls.txt.

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	chMatch  = iota + 1 // a redirect target matched one of the paths
	chDone              // the chain ended normally without a match
	chNoResp            // the first request got no answer
	chBroken            // a later redirect target did not answer (retry later)
	chJoined            // reached a page the other chain already opened
	chLocal             // a problem on this machine
)

type chainResult struct {
	state         int
	joined        bool // stopped because the other chain already followed the rest
	trusted       bool // false: https answered with a certificate for another site
	redirected    bool
	firstRedirect string
	matchURL      string
	pattern       string
	via           string
	finalURL      string
	finalCode     int
	note          string
	reason        string
	localMsg      string
	connFail      bool
	suspicious    bool
	ip            string
}

func (c *chainResult) end() int {
	if c.matchURL != "" {
		return chMatch
	}
	return chDone
}

func addNote(a, b string) string {
	switch {
	case b == "":
		return a
	case a == "":
		return b
	}
	return a + "; " + b
}

func isRedirectCode(c int) bool {
	return c == 301 || c == 302 || c == 303 || c == 307 || c == 308
}

// visitSet lets the two chains of one domain share work: when http:// is sent
// to https://, it waits for the https chain's answer instead of asking again.
type visitSet struct {
	mu sync.Mutex
	m  map[string]*visit
}

type visit struct {
	done   chan struct{}
	owner  int
	ok     bool
	reason string
}

func (v *visitSet) claim(key string, owner int) (*visit, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if e, ok := v.m[key]; ok {
		return e, false
	}
	e := &visit{done: make(chan struct{}), owner: owner}
	v.m[key] = e
	return e, true
}

func (x *visit) finish(ok bool, reason string) {
	x.ok, x.reason = ok, reason
	close(x.done)
}

// hostCache keeps the DNS answers for the hosts met while checking one domain.
type hostCache struct {
	res   *resolver
	start int
	to    time.Duration
	mu    sync.Mutex
	m     map[string]dnsResult
}

func newHostCache(r *resolver, start int, to time.Duration) *hostCache {
	return &hostCache{res: r, start: start, to: to, m: map[string]dnsResult{}}
}

func (c *hostCache) seed(host string, ips []netip.Addr) {
	c.mu.Lock()
	c.m[host] = dnsResult{kind: dnsOK, ips: ips}
	c.mu.Unlock()
}

func (c *hostCache) lookup(ctx context.Context, host string) dnsResult {
	c.mu.Lock()
	r, ok := c.m[host]
	c.mu.Unlock()
	if ok {
		return r
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Is4() {
			r = dnsResult{kind: dnsOK, ips: []netip.Addr{a}}
		} else {
			r = dnsResult{kind: dnsNoData} // IPv6-only target: unreachable over IPv4
		}
	} else {
		r = c.res.lookup(ctx, host, c.start, c.to)
	}
	if r.kind != dnsFail && r.kind != dnsLocal {
		c.mu.Lock()
		c.m[host] = r
		c.mu.Unlock()
	}
	return r
}

// normalizeURLHost lowercases the host, drops a trailing dot and converts
// Unicode names to xn-- form. False if the host is not usable.
func normalizeURLHost(u *url.URL) bool {
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "" {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Is6() {
			h = "[" + h + "]"
		}
	} else {
		if !isASCII(h) {
			x, ok := toASCII(h)
			if !ok {
				return false
			}
			h = x
		}
		if !validHost(h) {
			return false
		}
	}
	if p := u.Port(); p != "" {
		u.Host = h + ":" + p
	} else {
		u.Host = h
	}
	return true
}

// fetchURL resolves the URL's host and requests it. end=true means the chain
// cannot go on for good (target host does not exist, private IP, ...).
func (e *engine) fetchURL(ctx context.Context, u *url.URL, attempt int, to timeouts, hc *hostCache) (r fetchResult, end bool) {
	dr := hc.lookup(ctx, u.Hostname())
	switch dr.kind {
	case dnsLocal:
		return fetchResult{local: true, localMsg: dr.msg}, false
	case dnsFail:
		return fetchResult{reason: dr.reason}, false
	case dnsNXDomain:
		return fetchResult{reason: "redirect target " + u.Hostname() + " does not exist"}, true
	case dnsNoData:
		return fetchResult{reason: "redirect target " + u.Hostname() + " has no IPv4 address"}, true
	}
	ips := e.filterIPs(dr.ips)
	if len(ips) == 0 {
		return fetchResult{reason: "redirect target " + u.Hostname() + " is a private IP (not opened)"}, true
	}
	return e.fx.fetch(ctx, u, ips, attempt, to, true, e.cfg.bodyLimit > 0), false
}

func (e *engine) matchPath(u *url.URL) string {
	for _, p := range e.patterns {
		if p.match(u) {
			return p.raw
		}
	}
	return ""
}

func (e *engine) followChain(ctx context.Context, id int, start *url.URL, attempt int, to timeouts, hc *hostCache, vis *visitSet) chainResult {
	res := chainResult{trusted: true}
	cur := start
	for hop := 0; ; hop++ {
		key := cleanURL(cur)
		v, owner := vis.claim(key, id)
		if !owner {
			select {
			case <-v.done:
			case <-ctx.Done():
				res.state, res.reason = chBroken, "canceled"
				return res
			}
			switch {
			case v.ok && v.owner == id:
				res.note = addNote(res.note, "redirect loop")
				res.state = res.end()
			case v.ok:
				res.state, res.joined = chJoined, true
				if res.matchURL != "" {
					res.state = chMatch
				}
			case hop == 0:
				res.state, res.reason = chNoResp, v.reason
			default:
				res.reason = "hop " + itoa(hop) + ": " + v.reason
				res.state = chBroken
				if res.matchURL != "" {
					res.state = chMatch
				}
			}
			return res
		}
		r, endChain := e.fetchURL(ctx, cur, attempt, to, hc)
		// ok for the other chain = "this page has a final answer" (it answered,
		// or its host does not exist / is private): it can rely on our result
		v.finish(r.ok || endChain, r.reason)
		switch {
		case r.local:
			res.state, res.localMsg = chLocal, r.localMsg
			return res
		case !r.ok && endChain:
			res.note = addNote(res.note, r.reason)
			res.finalURL, res.finalCode = key, 0
			res.state = res.end()
			return res
		case !r.ok && hop == 0:
			res.state, res.reason, res.connFail, res.suspicious = chNoResp, r.reason, r.connFail, r.suspicious
			if r.ip.IsValid() {
				res.ip = r.ip.String()
			}
			return res
		case !r.ok:
			res.reason = "hop " + itoa(hop) + ": " + r.reason
			res.suspicious = res.suspicious || r.suspicious
			res.state = chBroken
			if res.matchURL != "" {
				res.state = chMatch
			}
			return res
		}
		if hop == 0 {
			res.ip = r.ip.String()
			if cur.Scheme == "https" && !r.certOK {
				res.trusted = false
			}
		}
		res.finalURL, res.finalCode = key, r.code

		next, via := "", ""
		switch {
		case isRedirectCode(r.code) && strings.TrimSpace(r.location) != "":
			next, via = r.location, itoa(r.code)
		case r.location == "" && r.refresh != "":
			if t := refreshTarget(r.refresh); t != "" {
				next, via = t, "refresh-header"
			}
		}
		if next == "" && len(r.body) > 0 {
			next, via = findHTMLRedirect(r.body)
		}
		if next == "" {
			res.state = res.end()
			return res
		}
		nu, ok := resolveRef(cur, next)
		web := ok && (nu.Scheme == "http" || nu.Scheme == "https")
		if web && !normalizeURLHost(nu) {
			ok = false
		}
		if !ok {
			res.note = addNote(res.note, "unusable redirect target "+strings.TrimSpace(next))
			res.state = res.end()
			return res
		}
		target := cleanURL(nu)
		res.redirected = true
		if res.firstRedirect == "" {
			res.firstRedirect = target
		}
		if res.matchURL == "" {
			if p := e.matchPath(nu); p != "" {
				res.matchURL, res.pattern, res.via = target, p, via
			}
		}
		if !web {
			res.note = addNote(res.note, "redirects to a "+nu.Scheme+": link")
			res.finalURL, res.finalCode = target, 0
			res.state = res.end()
			return res
		}
		if hop+1 > e.cfg.maxHops {
			res.note = addNote(res.note, "more than "+itoa(e.cfg.maxHops)+" redirects")
			res.finalURL, res.finalCode = target, 0
			res.state = res.end()
			return res
		}
		cur = nu
	}
}

const (
	hrFound  = iota + 1 // a real answer: matched, or followed to the end without a match
	hrRetry             // a redirect target did not answer: try the domain again later
	hrNoResp            // nothing answered
	hrLocal             // a problem on this machine
)

type hostResult struct {
	kind       int
	verdict    verdict
	c          chainResult
	note       string
	reason     string
	localMsg   string
	connFail   bool
	suspicious bool
	ip         string
}

// checkHost follows https://host/ and http://host/ in parallel.
func (e *engine) checkHost(ctx context.Context, host string, attempt int, to timeouts, hc *hostCache) hostResult {
	vis := &visitSet{m: map[string]*visit{}}
	starts := [2]*url.URL{{Scheme: "https", Host: host, Path: "/"}, {Scheme: "http", Host: host, Path: "/"}}
	var res [2]chainResult
	var wg sync.WaitGroup
	for i := range starts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res[i] = e.followChain(ctx, i, starts[i], attempt, to, hc, vis)
		}(i)
	}
	wg.Wait()
	return combine(res[0], res[1])
}

// combine decides one answer from the https and http chains.
func combine(hs, hp chainResult) hostResult {
	cs := [2]chainResult{hs, hp}
	for _, c := range cs {
		if c.state == chLocal {
			return hostResult{kind: hrLocal, localMsg: c.localMsg}
		}
	}
	found := func(c chainResult, note string) hostResult {
		v := vNoRedirect
		switch {
		case c.matchURL != "":
			v = vMatch
		case c.redirected:
			v = vRedirect
		}
		if v == vNoRedirect { // e.g. http:// redirected to https://, which then answered directly
			for _, d := range cs {
				if d.trusted == c.trusted && d.redirected {
					v = vRedirect
					c.firstRedirect = d.firstRedirect
				}
			}
		}
		return hostResult{kind: hrFound, verdict: v, c: c, note: note}
	}
	// 1. a chain we trust reached one of the paths (prefer the one that
	// followed the redirects to the end: it has the full details)
	for _, joined := range []bool{false, true} {
		for _, c := range cs {
			if c.state == chMatch && c.trusted && c.joined == joined {
				return found(c, "")
			}
		}
	}
	// 2. a chain broke half-way: it might still lead to a path, so retry later
	for _, c := range cs {
		if c.state == chBroken {
			return hostResult{kind: hrRetry, verdict: vRedirect, c: c, reason: c.reason,
				suspicious: hs.suspicious || hp.suspicious}
		}
	}
	// 3. a chain we trust went to the end without a match
	for _, want := range []int{chDone, chJoined} {
		for _, c := range cs {
			if c.state == want && c.trusted {
				note := ""
				for _, d := range cs {
					if !d.trusted && d.matchURL != "" {
						note = "https shows another site (wrong certificate) that redirects to " + d.matchURL
					}
				}
				return found(c, note)
			}
		}
	}
	// 4. the only answer came over https with a certificate for another site
	for _, c := range cs {
		if c.state == chMatch || c.state == chDone || c.state == chJoined {
			return found(c, "only https answered, with a certificate for another site")
		}
	}
	// 5. nothing answered
	ip := hs.ip
	if ip == "" {
		ip = hp.ip
	}
	return hostResult{kind: hrNoResp, reason: "https=" + hs.reason + ",http=" + hp.reason,
		connFail: hs.connFail && hp.connFail, suspicious: hs.suspicious || hp.suspicious, ip: ip}
}

func hostOutcome(hr hostResult) outcome {
	switch hr.kind {
	case hrLocal:
		return outcome{local: true, localMsg: hr.localMsg}
	case hrFound:
		c := hr.c
		return outcome{conclusive: true, verdict: hr.verdict, matchURL: c.matchURL, pattern: c.pattern, via: c.via,
			firstRedirect: c.firstRedirect, finalURL: c.finalURL, finalCode: c.finalCode, note: addNote(c.note, hr.note)}
	case hrRetry:
		c := hr.c
		return outcome{partial: vRedirect, reason: hr.reason, suspicious: hr.suspicious,
			firstRedirect: c.firstRedirect, finalURL: c.finalURL, finalCode: c.finalCode,
			note: addNote(c.note, "redirect chain broke ("+hr.reason+")")}
	}
	return outcome{partial: vDead, reason: hr.reason, note: hr.reason, suspicious: hr.suspicious, connFail: hr.connFail, ip: hr.ip}
}
