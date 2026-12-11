package main

// One HTTP request to one URL, done by hand on a raw connection so every
// failure can be classified exactly (refused, timeout, TLS, local problem).

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type timeouts struct {
	dns, connect, tls, read time.Duration
}

type fetchResult struct {
	ok         bool // the server answered
	code       int
	location   string
	refresh    string // "Refresh: 0; url=..." header
	body       []byte // start of an HTML page (for meta-refresh / JavaScript redirects)
	nonHTTP    bool
	certOK     bool // https: the certificate is for this host name
	ip         netip.Addr
	reason     string
	local      bool
	localMsg   string
	connFail   bool
	suspicious bool
}

type fetcher struct {
	httpPort  int
	httpsPort int
	ua        string
	maxIPs    int
	bodyLimit int
	limit     *ipLimiter
	seen      *ipSeen
	neg       *negCache
	epoch     func() int64
	ciphers   []uint16
	dialer    net.Dialer
}

func newFetcher(cfg *config) *fetcher {
	var cs []uint16
	for _, s := range tls.CipherSuites() {
		cs = append(cs, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		cs = append(cs, s.ID)
	}
	return &fetcher{
		httpPort:  cfg.httpPort,
		httpsPort: cfg.httpsPort,
		ua:        cfg.userAgent,
		maxIPs:    cfg.maxIPs,
		bodyLimit: cfg.bodyLimit,
		limit:     newIPLimiter(cfg.perIP),
		seen:      newIPSeen(),
		neg:       &negCache{m: map[netip.AddrPort]negEntry{}},
		epoch:     func() int64 { return 0 },
		ciphers:   cs,
		dialer:    net.Dialer{KeepAlive: -1},
	}
}

func (f *fetcher) tlsConfig(host string) *tls.Config {
	c := &tls.Config{
		InsecureSkipVerify: true, // any answer counts; the name is checked separately
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       f.ciphers,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		NextProtos:         []string{"http/1.1"},
	}
	if _, err := netip.ParseAddr(host); err != nil {
		c.ServerName = host
	}
	return c
}

func (f *fetcher) port(u *url.URL) int {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	if u.Scheme == "https" {
		return f.httpsPort
	}
	return f.httpPort
}

var uriCleaner = strings.NewReplacer(" ", "%20", "\t", "%09", "\r", "", "\n", "")

func (f *fetcher) request(u *url.URL) string {
	uri := u.RequestURI()
	if uri == "" || uri[0] != '/' {
		uri = "/" + strings.TrimPrefix(uri, "/")
	}
	return "GET " + uriCleaner.Replace(uri) + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"User-Agent: " + f.ua + "\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Accept-Encoding: identity\r\n" +
		"Connection: close\r\n\r\n"
}

// fetch requests u, trying the main IP plus a rotating backup IP.
func (f *fetcher) fetch(ctx context.Context, u *url.URL, ips []netip.Addr, attempt int, to timeouts, useLimit, readBody bool) fetchResult {
	var last fetchResult
	for k, ip := range pickIPs(ips, attempt, f.maxIPs) {
		r := f.fetchIP(ctx, u, ip, to, useLimit, readBody)
		if r.ok || r.local || ctx.Err() != nil {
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

// pickIPs: always the first IP DNS gave (what a browser uses) plus backups
// that rotate between attempts.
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

var aLongTimeAgo = time.Unix(1, 0)

func (f *fetcher) fetchIP(ctx context.Context, u *url.URL, ip netip.Addr, to timeouts, useLimit, readBody bool) fetchResult {
	ap := netip.AddrPortFrom(ip, uint16(f.port(u)))
	if useLimit {
		if reason, ok := f.neg.get(ap, f.epoch()); ok {
			return fetchResult{reason: reason, connFail: true, ip: ip}
		}
		release, ok := f.limit.acquire(ctx, ip)
		if !ok {
			return fetchResult{reason: "canceled", ip: ip}
		}
		defer release()
		if reason, ok := f.neg.get(ap, f.epoch()); ok {
			return fetchResult{reason: reason, connFail: true, ip: ip}
		}
	}
	ep := f.epoch()
	dctx, dcancel := context.WithTimeout(ctx, to.connect)
	conn, err := f.dialer.DialContext(dctx, "tcp4", ap.String())
	dcancel()
	if err != nil {
		r := classify(ctx, "connect", err)
		r.ip = ip
		if r.connFail && useLimit {
			if f.seen.recent(ap) {
				r.suspicious = true
			} else {
				f.neg.put(ap, r.reason, ep)
			}
		}
		return r
	}
	if useLimit {
		f.seen.mark(ap)
		f.neg.del(ap)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(aLongTimeAgo) })
	defer stop()

	var c net.Conn = conn
	certOK := true
	if u.Scheme == "https" {
		conn.SetDeadline(time.Now().Add(to.tls))
		host := u.Hostname()
		tc := tls.Client(conn, f.tlsConfig(host))
		if err := tc.Handshake(); err != nil {
			r := classify(ctx, "tls", err)
			r.ip = ip
			return r
		}
		certOK = certMatches(tc.ConnectionState(), host)
		c = tc
	}
	conn.SetDeadline(time.Now().Add(to.read))
	if ctx.Err() != nil {
		return fetchResult{reason: "canceled", ip: ip}
	}
	if _, err := io.WriteString(c, f.request(u)); err != nil {
		r := classify(ctx, "write", err)
		r.ip = ip
		return r
	}
	cr := &countReader{r: c}
	br := bufio.NewReaderSize(cr, 4096)
	var resp *http.Response
	for i := 0; i < 5; i++ { // skip "103 Early Hints" and other 1xx before the real answer
		resp, err = http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode >= 200 || resp.StatusCode == 101 {
			break
		}
	}
	if err != nil {
		if cr.n > 0 && ctx.Err() == nil {
			code := statusFromHead(cr.head)
			return fetchResult{ok: true, code: code, nonHTTP: code == 0, certOK: certOK, ip: ip}
		}
		r := classify(ctx, "read", err)
		r.ip = ip
		return r
	}
	res := fetchResult{ok: true, code: resp.StatusCode, location: resp.Header.Get("Location"),
		refresh: resp.Header.Get("Refresh"), certOK: certOK, ip: ip}
	if readBody && f.bodyLimit > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 && looksHTML(resp.Header.Get("Content-Type")) {
		res.body, _ = io.ReadAll(io.LimitReader(resp.Body, int64(f.bodyLimit)))
	}
	return res
}

func looksHTML(ct string) bool {
	ct = strings.ToLower(ct)
	return ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "xml")
}

// certMatches tells whether the server's certificate is for this host name.
// A different name means we reached the server's default site, not this
// domain's (a browser would show a certificate error there).
func certMatches(cs tls.ConnectionState, host string) bool {
	if len(cs.PeerCertificates) == 0 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return cs.PeerCertificates[0].VerifyHostname(host) == nil
}

type countReader struct {
	r    io.Reader
	n    int64
	head []byte
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if len(c.head) < 32 {
		c.head = append(c.head, b[:min(n, 32-len(c.head))]...)
	}
	c.n += int64(n)
	return n, err
}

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

// ---------------------------------------------------------------- errors

// Errors from THIS machine running out of something, never from the website.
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

func classify(ctx context.Context, phase string, err error) fetchResult {
	if ctx.Err() != nil {
		return fetchResult{reason: "canceled"}
	}
	if isLocalErr(err) {
		return fetchResult{local: true, localMsg: err.Error(), reason: "local"}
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
	return fetchResult{reason: phase + "_" + why, connFail: phase == "connect"}
}

func itoa(i int) string { return strconv.Itoa(i) }

// ---------------------------------------------------------------- per-IP state

// ipLimiter caps simultaneous connections to one IP (shared hosting, parking).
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

// ipSeen remembers ip:ports that accepted a connection recently; if one of
// them suddenly stops answering, that failure is not blamed on the domain.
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

// negCache: an ip:port that refused or timed out moments ago (and has not
// accepted anything for minutes) is not dialed again for negTTL. A failed TCP
// connect does not depend on the domain, so this loses no accuracy.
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

// cleanup forgets old entries of both maps once a minute.
func (f *fetcher) cleanup(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		cutSeen := time.Now().Add(-seenWindow).UnixNano()
		f.seen.mu.Lock()
		for k, v := range f.seen.m {
			if v < cutSeen {
				delete(f.seen.m, k)
			}
		}
		f.seen.mu.Unlock()
		cutNeg := time.Now().Add(-negTTL).UnixNano()
		f.neg.mu.Lock()
		for k, v := range f.neg.m {
			if v.at < cutNeg {
				delete(f.neg.m, k)
			}
		}
		f.neg.mu.Unlock()
	}
}
