package main

// HTTP probing. A domain is alive when any server sends back an HTTP reply
// (any status code) on https:// or http://. https:// is tried first; http://
// starts as soon as https:// fails, or after a short head start (-stagger),
// whichever comes first. The first reply wins.

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type timeouts struct {
	dns, connect, tls, read time.Duration
}

type probeResult struct {
	alive      bool
	scheme     string
	code       int
	nonHTTP    bool
	ip         netip.Addr
	reason     string
	local      bool
	localMsg   string
	connFail   bool // every connection attempt failed before the server said anything
	suspicious bool // failed on an ip:port that worked minutes ago for another domain
}

type prober struct {
	httpPort  int
	httpsPort int
	ua        string
	maxIPs    int
	stagger   time.Duration
	limit     *ipLimiter
	seen      *ipSeen
	neg       *negCache
	epoch     func() int64
	ciphers   []uint16
	dialer    net.Dialer
}

func newProber(cfg *config) *prober {
	var cs []uint16
	for _, s := range tls.CipherSuites() {
		cs = append(cs, s.ID)
	}
	// Old servers still count as alive, so offer the legacy suites too.
	for _, s := range tls.InsecureCipherSuites() {
		cs = append(cs, s.ID)
	}
	return &prober{
		httpPort:  cfg.httpPort,
		httpsPort: cfg.httpsPort,
		ua:        cfg.userAgent,
		maxIPs:    cfg.maxIPs,
		stagger:   cfg.stagger,
		limit:     newIPLimiter(cfg.perIP),
		seen:      newIPSeen(),
		neg:       &negCache{m: map[netip.AddrPort]negEntry{}},
		epoch:     func() int64 { return 0 },
		ciphers:   cs,
		dialer:    net.Dialer{KeepAlive: -1},
	}
}

func (p *prober) tlsConfig(host string) *tls.Config {
	c := &tls.Config{
		// We only need to know that a server answers, not who signed its
		// certificate, so expired / self-signed certificates still count.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       p.ciphers,
		// Classic curves only: the newer post-quantum key share makes the first
		// packet much bigger, which some old servers and middleboxes choke on.
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		NextProtos:       []string{"http/1.1"},
	}
	if _, err := netip.ParseAddr(host); err != nil {
		c.ServerName = host
	}
	return c
}

func (p *prober) request(host string) string {
	return "GET / HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"User-Agent: " + p.ua + "\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Connection: close\r\n\r\n"
}

// probe checks host (already resolved to ips) over https and http.
func (p *prober) probe(ctx context.Context, host string, ips []netip.Addr, attempt int, to timeouts, useLimit bool) probeResult {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type msg struct {
		scheme string
		r      probeResult
	}
	ch := make(chan msg, 2)
	launch := func(scheme string) {
		go func() { ch <- msg{scheme, p.probeScheme(ctx, scheme, host, ips, attempt, to, useLimit)} }()
	}
	launch("https")
	launched, got := 1, 0
	if attempt > 0 {
		// a retry: we already know it's not quick, so try both at once
		launch("http")
		launched = 2
	}
	timer := time.NewTimer(p.stagger)
	defer timer.Stop()
	var hs, hp probeResult
	for {
		select {
		case m := <-ch:
			got++
			if m.r.alive {
				m.r.scheme = m.scheme
				return m.r
			}
			if m.scheme == "https" {
				hs = m.r
			} else {
				hp = m.r
			}
			if launched == 1 {
				launch("http")
				launched = 2
				continue
			}
			if got == launched {
				return combine(hs, hp)
			}
		case <-timer.C:
			if launched == 1 {
				launch("http")
				launched = 2
			}
		case <-ctx.Done():
			return probeResult{reason: "canceled"}
		}
	}
}

func combine(hs, hp probeResult) probeResult {
	r := probeResult{
		reason:     "https=" + hs.reason + ",http=" + hp.reason,
		connFail:   hs.connFail && hp.connFail,
		suspicious: hs.suspicious || hp.suspicious,
		ip:         hs.ip,
	}
	if hs.local || hp.local {
		r.local = true
		r.localMsg = hs.localMsg
		if r.localMsg == "" {
			r.localMsg = hp.localMsg
		}
	}
	return r
}

// pickIPs returns which addresses to try on this attempt: always the first
// one DNS gave (what a browser uses), plus others that rotate between
// attempts, so every retry re-tests the main IP with longer timeouts and also
// covers a different backup IP.
func pickIPs(ips []netip.Addr, attempt, maxIPs int) []netip.Addr {
	if len(ips) <= maxIPs {
		return ips
	}
	out := []netip.Addr{ips[0]}
	rest := len(ips) - 1
	for k := 0; k < maxIPs-1; k++ {
		out = append(out, ips[1+(attempt*(maxIPs-1)+k)%rest])
	}
	return out
}

func (p *prober) probeScheme(ctx context.Context, scheme, host string, ips []netip.Addr, attempt int, to timeouts, useLimit bool) probeResult {
	var last probeResult
	for k, ip := range pickIPs(ips, attempt, p.maxIPs) {
		r := p.probeIP(ctx, scheme, host, ip, to, useLimit)
		if r.alive || r.local || ctx.Err() != nil {
			return r
		}
		if k > 0 {
			r.connFail = r.connFail && last.connFail
			r.suspicious = r.suspicious || last.suspicious
		}
		last = r
	}
	return last
}

var aLongTimeAgo = time.Unix(1, 0)

func (p *prober) probeIP(ctx context.Context, scheme, host string, ip netip.Addr, to timeouts, useLimit bool) probeResult {
	port := p.httpPort
	if scheme == "https" {
		port = p.httpsPort
	}
	ap := netip.AddrPortFrom(ip, uint16(port))
	if useLimit {
		if reason, ok := p.neg.get(ap, p.epoch()); ok {
			return probeResult{reason: reason, connFail: true, ip: ip}
		}
		release, ok := p.limit.acquire(ctx, ip)
		if !ok {
			return probeResult{reason: "canceled", ip: ip}
		}
		defer release()
		// another check may have learned something while we waited for a slot
		if reason, ok := p.neg.get(ap, p.epoch()); ok {
			return probeResult{reason: reason, connFail: true, ip: ip}
		}
	}
	ep := p.epoch()
	dctx, dcancel := context.WithTimeout(ctx, to.connect)
	conn, err := p.dialer.DialContext(dctx, "tcp4", ap.String())
	dcancel()
	if err != nil {
		r := classify(ctx, "connect", err)
		r.ip = ip
		if r.connFail && useLimit {
			if p.seen.recent(ap) {
				r.suspicious = true
			} else {
				p.neg.put(ap, r.reason, ep)
			}
		}
		return r
	}
	if useLimit {
		p.seen.mark(ap)
		p.neg.del(ap)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(aLongTimeAgo) })
	defer stop()

	var c net.Conn = conn
	if scheme == "https" {
		conn.SetDeadline(time.Now().Add(to.tls))
		tc := tls.Client(conn, p.tlsConfig(host))
		if err := tc.Handshake(); err != nil {
			r := classify(ctx, "tls", err)
			r.ip = ip
			return r
		}
		c = tc
	}
	conn.SetDeadline(time.Now().Add(to.read))
	if ctx.Err() != nil {
		return probeResult{reason: "canceled", ip: ip}
	}
	if _, err := io.WriteString(c, p.request(host)); err != nil {
		r := classify(ctx, "write", err)
		r.ip = ip
		return r
	}
	cr := &countReader{r: c}
	resp, err := http.ReadResponse(bufio.NewReaderSize(cr, 4096), nil)
	if err == nil {
		return probeResult{alive: true, code: resp.StatusCode, ip: ip}
	}
	if cr.n > 0 && ctx.Err() == nil {
		// The server sent something back, just not complete/valid HTTP.
		// It answered, so it is alive; keep the status code if there is one.
		if code := statusFromHead(cr.head); code > 0 {
			return probeResult{alive: true, code: code, ip: ip}
		}
		return probeResult{alive: true, nonHTTP: true, ip: ip}
	}
	r := classify(ctx, "read", err)
	r.ip = ip
	return r
}

type countReader struct {
	r    io.Reader
	n    int64
	head []byte // first bytes received
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if len(c.head) < 32 {
		c.head = append(c.head, b[:min(n, 32-len(c.head))]...)
	}
	c.n += int64(n)
	return n, err
}

// statusFromHead reads the code from "HTTP/1.1 200 ..." (0 if not HTTP).
func statusFromHead(h []byte) int {
	if len(h) < 12 || string(h[:5]) != "HTTP/" {
		return 0
	}
	i := 5
	for i < len(h) && h[i] != ' ' {
		i++
	}
	if i+4 > len(h) {
		return 0
	}
	code, err := strconv.Atoi(string(h[i+1 : i+4]))
	if err != nil || code < 100 || code > 999 {
		return 0
	}
	return code
}

// Errors that come from THIS machine running out of something, never from the
// website. A check that hits one of these is repeated, not counted.
var localErrnos = []error{
	syscall.EMFILE, syscall.ENFILE, syscall.EADDRNOTAVAIL, syscall.ENOBUFS,
	syscall.ENOMEM, syscall.EPERM, syscall.EACCES, syscall.EAGAIN,
}

func isLocalErr(err error) bool {
	for _, e := range localErrnos {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func classify(ctx context.Context, phase string, err error) probeResult {
	if ctx.Err() != nil {
		return probeResult{reason: "canceled"}
	}
	if isLocalErr(err) {
		return probeResult{local: true, localMsg: err.Error(), reason: "local"}
	}
	var why string
	var oe *net.OpError
	var rhe tls.RecordHeaderError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		why = "refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		why = "reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		why = "unreachable"
	case isTimeout(err):
		why = "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		why = "closed"
	case errors.As(err, &oe) && oe.Op == "remote error":
		why = "alert"
	case errors.As(err, &rhe):
		why = "not_tls"
	default:
		why = "error"
	}
	return probeResult{reason: phase + "_" + why, connFail: phase == "connect"}
}

// ipLimiter caps simultaneous connections to one IP address. Parking and
// shared hosting put thousands of domains on one IP; hammering it can get
// you rate-limited, which would look like dead domains.
type ipLimiter struct {
	limit int
	mu    sync.Mutex
	m     map[netip.Addr]*ipSlot
}

type ipSlot struct {
	sem  chan struct{}
	refs int
}

func newIPLimiter(limit int) *ipLimiter {
	if limit <= 0 {
		return nil
	}
	return &ipLimiter{limit: limit, m: map[netip.Addr]*ipSlot{}}
}

func (l *ipLimiter) acquire(ctx context.Context, ip netip.Addr) (func(), bool) {
	if l == nil {
		return func() {}, true
	}
	l.mu.Lock()
	s := l.m[ip]
	if s == nil {
		s = &ipSlot{sem: make(chan struct{}, l.limit)}
		l.m[ip] = s
	}
	s.refs++
	l.mu.Unlock()
	unref := func() {
		l.mu.Lock()
		s.refs--
		if s.refs == 0 {
			delete(l.m, ip)
		}
		l.mu.Unlock()
	}
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem; unref() }, true
	case <-ctx.Done():
		unref()
		return nil, false
	}
}

// ipSeen remembers ip:ports that accepted a connection recently. If such an
// address suddenly stops answering, the problem is that server or the path to
// it (rate limit, blip), not the domain, so the check is repeated later.
type ipSeen struct {
	mu sync.Mutex
	m  map[netip.AddrPort]int64
}

const seenWindow = 5 * time.Minute

func newIPSeen() *ipSeen { return &ipSeen{m: map[netip.AddrPort]int64{}} }

func (s *ipSeen) mark(ap netip.AddrPort) {
	now := time.Now().UnixNano()
	s.mu.Lock()
	s.m[ap] = now
	s.mu.Unlock()
}

func (s *ipSeen) recent(ap netip.AddrPort) bool {
	s.mu.Lock()
	t, ok := s.m[ap]
	s.mu.Unlock()
	return ok && time.Since(time.Unix(0, t)) < seenWindow
}

// negCache: if an ip:port refused or timed out moments ago and has not
// accepted anything for minutes, other domains on it reuse that result for
// negTTL instead of each waiting out the same timeout. A failed TCP connect
// does not depend on the domain name, so this loses no accuracy; it is
// forgotten after any network problem on our side (epoch change).
type negCache struct {
	mu sync.Mutex
	m  map[netip.AddrPort]negEntry
}

type negEntry struct {
	reason string
	at     int64
	epoch  int64
}

const negTTL = 30 * time.Second

func (c *negCache) get(ap netip.AddrPort, epoch int64) (string, bool) {
	c.mu.Lock()
	e, ok := c.m[ap]
	c.mu.Unlock()
	if !ok || e.epoch != epoch || time.Since(time.Unix(0, e.at)) > negTTL {
		return "", false
	}
	return e.reason, true
}

func (c *negCache) put(ap netip.AddrPort, reason string, epoch int64) {
	c.mu.Lock()
	c.m[ap] = negEntry{reason: reason, at: time.Now().UnixNano(), epoch: epoch}
	c.mu.Unlock()
}

func (c *negCache) del(ap netip.AddrPort) {
	c.mu.Lock()
	delete(c.m, ap)
	c.mu.Unlock()
}

func (s *ipSeen) cleanup(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		cut := time.Now().Add(-seenWindow).UnixNano()
		s.mu.Lock()
		for k, v := range s.m {
			if v < cut {
				delete(s.m, k)
			}
		}
		s.mu.Unlock()
	}
}

func (c *negCache) cleanup(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		cut := time.Now().Add(-negTTL).UnixNano()
		c.mu.Lock()
		for k, v := range c.m {
			if v.at < cut {
				delete(c.m, k)
			}
		}
		c.mu.Unlock()
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
