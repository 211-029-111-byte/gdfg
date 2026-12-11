package main

// The scheduler. Every input domain becomes a job that ends in exactly one
// result line. Failed checks are retried later (not immediately) with longer
// timeouts, and a "dead" verdict is only written after the canary sites prove
// this machine's own network was fine around the time of the last try.

import (
	"container/heap"
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxLocalErrs = 30 // local-error repeats before giving up on a domain (UNKNOWN)
	maxSuspects  = 3  // times a failure on a recently-working ip:port is not counted
)

type verdict string

const (
	vAlive   verdict = "ALIVE"
	vDead    verdict = "DEAD"
	vUnknown verdict = "UNKNOWN"
)

type job struct {
	line      int64
	domain    string
	ip        netip.Addr // set when the input line is an IP address
	attempts  int        // counted tries so far
	localErrs int
	suspects  int
	notBefore time.Time
	hidx      int
}

type outcome struct {
	alive      bool
	code       int
	url        string
	ip         string
	reason     string
	final      bool // a definite "no" that retrying won't change (e.g. NXDOMAIN)
	local      bool // problem on this machine: repeat, don't count
	localMsg   string
	connFail   bool
	suspicious bool
}

type result struct {
	line     int64
	domain   string
	verdict  verdict
	code     int
	url      string
	ip       string
	reason   string
	attempts int
	at       time.Time
}

// ---------------------------------------------------------------- gate

// gate pauses new checks while something is wrong on our side. epoch goes up
// every time it closes, so a check that overlapped a problem can be ignored.
const (
	blockCanary uint32 = 1 << iota
	blockConntrack
)

type gate struct {
	mu       sync.Mutex
	blockers uint32
	open     chan struct{}
	epoch    atomic.Int64
}

func newGate() *gate {
	g := &gate{open: make(chan struct{})}
	close(g.open)
	return g
}

func (g *gate) block(b uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blockers&b != 0 {
		return false
	}
	if g.blockers == 0 {
		g.open = make(chan struct{})
	}
	g.blockers |= b
	g.epoch.Add(1)
	return true
}

func (g *gate) unblock(b uint32) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blockers&b == 0 {
		return false
	}
	g.blockers &^= b
	if g.blockers == 0 {
		close(g.open)
	}
	return true
}

func (g *gate) wait(ctx context.Context) {
	g.mu.Lock()
	ch := g.open
	g.mu.Unlock()
	select {
	case <-ch:
	case <-ctx.Done():
	}
}

func (g *gate) isOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.blockers == 0
}

// ---------------------------------------------------------------- pacer

// pacer spaces out the start of checks (-rate per second), no bursts.
type pacer struct {
	mu   sync.Mutex
	gap  time.Duration
	next time.Time
}

func newPacer(rate float64) *pacer {
	if rate <= 0 {
		return nil
	}
	return &pacer{gap: time.Duration(float64(time.Second) / rate)}
}

func (p *pacer) wait(ctx context.Context) {
	if p == nil {
		return
	}
	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	t := p.next
	p.next = p.next.Add(p.gap)
	p.mu.Unlock()
	sleepCtx(ctx, time.Until(t))
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// ---------------------------------------------------------------- retry queue

type jobHeap []*job

func (h jobHeap) Len() int           { return len(h) }
func (h jobHeap) Less(i, j int) bool { return h[i].notBefore.Before(h[j].notBefore) }
func (h jobHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].hidx = i; h[j].hidx = j }
func (h *jobHeap) Push(x any)        { j := x.(*job); j.hidx = len(*h); *h = append(*h, j) }
func (h *jobHeap) Pop() any {
	old := *h
	n := len(old)
	j := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return j
}

// delayQueue hands out jobs once their retry time has come.
type delayQueue struct {
	mu   sync.Mutex
	h    jobHeap
	wake chan struct{}
	out  chan *job
	n    atomic.Int64
}

func newDelayQueue() *delayQueue {
	return &delayQueue{wake: make(chan struct{}, 1), out: make(chan *job)}
}

func (q *delayQueue) push(j *job) {
	q.mu.Lock()
	heap.Push(&q.h, j)
	q.mu.Unlock()
	q.n.Add(1)
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *delayQueue) run(ctx context.Context) {
	for {
		q.mu.Lock()
		var next *job
		wait := time.Duration(-1)
		if len(q.h) > 0 {
			if d := time.Until(q.h[0].notBefore); d <= 0 {
				next = heap.Pop(&q.h).(*job)
			} else {
				wait = d
			}
		}
		q.mu.Unlock()
		if next != nil {
			select {
			case q.out <- next:
				q.n.Add(-1)
			case <-ctx.Done():
				return
			}
			continue
		}
		if wait < 0 {
			select {
			case <-q.wake:
			case <-ctx.Done():
				return
			}
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-q.wake:
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
		t.Stop()
	}
}

// ---------------------------------------------------------------- stats

type stats struct {
	done, alive, dead, unknown atomic.Int64
	mu                         sync.Mutex
	reasons                    map[string]int64
}

func (s *stats) add(r *result) {
	s.done.Add(1)
	switch r.verdict {
	case vAlive:
		s.alive.Add(1)
	case vDead:
		s.dead.Add(1)
		s.mu.Lock()
		s.reasons[category(r.reason)]++
		s.mu.Unlock()
	case vUnknown:
		s.unknown.Add(1)
	}
}

// category groups detailed dead reasons for the summary.
func category(reason string) string {
	switch {
	case reason == "invalid_domain":
		return "invalid line (not a domain)"
	case strings.HasPrefix(reason, "dns_nxdomain"):
		return "domain does not exist (NXDOMAIN)"
	case strings.HasPrefix(reason, "dns_no_a_record"):
		return "no IPv4 address in DNS"
	case strings.HasPrefix(reason, "dns_private_ip"), reason == "private_ip":
		return "DNS points to a private/reserved IP"
	case strings.HasPrefix(reason, "dns_"):
		return "DNS lookup keeps failing (SERVFAIL/timeout)"
	}
	hs, hp := reason, reason
	if i := strings.Index(reason, ",http="); i >= 0 && strings.HasPrefix(reason, "https=") {
		hs, hp = reason[len("https="):i], reason[i+len(",http="):]
	}
	switch {
	case strings.HasPrefix(hs, "connect_timeout") && strings.HasPrefix(hp, "connect_timeout"):
		return "server not answering (connect timeout)"
	case strings.HasPrefix(hs, "connect_refused") && strings.HasPrefix(hp, "connect_refused"):
		return "connection refused (no web server)"
	case strings.HasPrefix(hs, "connect_") && strings.HasPrefix(hp, "connect_"):
		return "cannot connect (refused/timeout/unreachable)"
	}
	return "connects but never sends an HTTP reply"
}

// ---------------------------------------------------------------- engine

type deadCand struct {
	j     *job
	o     outcome
	epoch int64
	end   time.Time
}

type engine struct {
	cfg      *config
	res      *resolver
	prb      *prober
	gate     *gate
	pace     *pacer
	retry    *delayQueue
	fresh    chan *job
	out      chan *result
	st       *stats
	logf     func(string, ...any)
	canaryOn bool
	cancel   context.CancelFunc

	pending  atomic.Int64
	feedDone atomic.Bool
	allDone  chan struct{}
	doneOnce sync.Once

	deadMu  sync.Mutex
	deadBuf []deadCand

	localUntil   atomic.Int64
	lastLocalLog atomic.Int64

	active    atomic.Int64
	tries     atomic.Int64
	discarded atomic.Int64
	localErrs atomic.Int64

	writeErr atomic.Value
}

func newEngine(cfg *config, logf func(string, ...any), st *stats) *engine {
	e := &engine{
		cfg:      cfg,
		res:      &resolver{servers: cfg.resolvers},
		prb:      newProber(cfg),
		gate:     newGate(),
		pace:     newPacer(cfg.rate),
		retry:    newDelayQueue(),
		fresh:    make(chan *job, 256),
		out:      make(chan *result, 4096),
		st:       st,
		logf:     logf,
		canaryOn: len(cfg.canaries) > 0,
		allDone:  make(chan struct{}),
	}
	e.prb.epoch = e.gate.epoch.Load
	return e
}

func (e *engine) closeAllDone() { e.doneOnce.Do(func() { close(e.allDone) }) }

// feed reads the input and hands out every line not finished in an earlier run.
func (e *engine) feed(ctx context.Context, path string, done []uint32) error {
	defer func() {
		close(e.fresh)
		e.feedDone.Store(true)
		if e.pending.Load() == 0 {
			e.closeAllDone()
		}
	}()
	return readLines(path, func(n int64, line string) error {
		if !isJobLine(line) {
			return nil
		}
		if n < int64(len(done)) && done[n] != 0 {
			return nil // finished in an earlier run (verified by scanInput)
		}
		name, ip, bad := jobName(line)
		e.pending.Add(1)
		j := &job{line: n, domain: name, ip: ip}
		if bad != "" {
			e.finish(j, outcome{reason: bad}, vDead)
			return nil
		}
		select {
		case e.fresh <- j:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
}

func (e *engine) worker(ctx context.Context) {
	fresh := e.fresh
	for {
		var j *job
		select {
		case j = <-e.retry.out: // retries that are due go first
		default:
			select {
			case j = <-e.retry.out:
			case jj, ok := <-fresh:
				if !ok {
					fresh = nil
					continue
				}
				j = jj
			case <-e.allDone:
				return
			case <-ctx.Done():
				return
			}
		}
		e.process(ctx, j)
		if ctx.Err() != nil {
			return
		}
	}
}

func (e *engine) process(ctx context.Context, j *job) {
	for {
		e.gate.wait(ctx)
		e.waitLocal(ctx)
		e.pace.wait(ctx)
		if ctx.Err() != nil {
			return
		}
		if e.gate.isOpen() {
			break
		}
	}
	ep := e.gate.epoch.Load()
	e.active.Add(1)
	o := e.attempt(ctx, j)
	e.active.Add(-1)
	e.tries.Add(1)
	if ctx.Err() != nil {
		return // stopping: not recorded, will be checked again on resume
	}
	switch {
	case o.alive:
		j.attempts++
		e.finish(j, o, vAlive)
	case o.local:
		j.localErrs++
		e.localErrs.Add(1)
		e.noteLocal(o.localMsg)
		if j.localErrs >= maxLocalErrs {
			o.reason = "local_error"
			e.finish(j, o, vUnknown)
			return
		}
		e.requeue(j, time.Duration(min(j.localErrs, 10))*2*time.Second)
	default:
		if e.gate.epoch.Load() != ep || !e.gate.isOpen() {
			// Our network had a problem during this check: it says nothing
			// about the domain. Do it again once things are fine.
			e.discarded.Add(1)
			e.requeue(j, time.Second)
			return
		}
		if o.suspicious && j.suspects < maxSuspects {
			j.suspects++
			e.discarded.Add(1)
			e.requeue(j, e.cfg.retryDelay)
			return
		}
		j.attempts++
		if o.final || j.attempts > e.cfg.retries {
			e.addDead(j, o, ep)
			return
		}
		e.requeue(j, e.cfg.retryDelay*time.Duration(j.attempts))
	}
}

func (e *engine) requeue(j *job, d time.Duration) {
	// a little jitter so retries don't arrive in lockstep
	d += time.Duration(rand.Int64N(int64(d)/10 + 1))
	j.notBefore = time.Now().Add(d)
	e.retry.push(j)
}

func (e *engine) finish(j *job, o outcome, v verdict) {
	e.out <- &result{
		line: j.line, domain: j.domain, verdict: v, code: o.code, url: o.url,
		ip: o.ip, reason: o.reason, attempts: j.attempts, at: time.Now(),
	}
	if e.pending.Add(-1) == 0 && e.feedDone.Load() {
		e.closeAllDone()
	}
}

func (e *engine) addDead(j *job, o outcome, ep int64) {
	e.deadMu.Lock()
	e.deadBuf = append(e.deadBuf, deadCand{j: j, o: o, epoch: ep, end: time.Now()})
	e.deadMu.Unlock()
}

// settle writes the dead verdicts whose last try ended before cutoff, but only
// if no network problem was seen since that try began. The rest are retried.
func (e *engine) settle(cutoff time.Time) {
	ep := e.gate.epoch.Load()
	var fin, again []deadCand
	e.deadMu.Lock()
	keep := e.deadBuf[:0]
	for _, d := range e.deadBuf {
		switch {
		case !d.end.Before(cutoff):
			keep = append(keep, d)
		case d.epoch == ep:
			fin = append(fin, d)
		default:
			again = append(again, d)
		}
	}
	for i := len(keep); i < len(e.deadBuf); i++ {
		e.deadBuf[i] = deadCand{}
	}
	e.deadBuf = keep
	e.deadMu.Unlock()
	for _, d := range fin {
		e.finish(d.j, d.o, vDead)
	}
	for _, d := range again {
		d.j.attempts--
		e.discarded.Add(1)
		e.requeue(d.j, time.Second)
	}
}

func (e *engine) deadWaiting() int {
	e.deadMu.Lock()
	defer e.deadMu.Unlock()
	return len(e.deadBuf)
}

func (e *engine) noteLocal(msg string) {
	until := time.Now().Add(2 * time.Second).UnixNano()
	for {
		cur := e.localUntil.Load()
		if cur >= until || e.localUntil.CompareAndSwap(cur, until) {
			break
		}
	}
	now := time.Now().UnixNano()
	last := e.lastLocalLog.Load()
	if now-last > int64(10*time.Second) && e.lastLocalLog.CompareAndSwap(last, now) {
		e.logf("WARNING: problem on THIS machine, not the website: %s\n"+
			"         Pausing 2s and repeating those checks (nothing is marked dead because of it). If this keeps showing, lower -c.", msg)
	}
}

func (e *engine) waitLocal(ctx context.Context) {
	for ctx.Err() == nil {
		d := time.Until(time.Unix(0, e.localUntil.Load()))
		if d <= 0 {
			return
		}
		sleepCtx(ctx, d)
	}
}

// ---------------------------------------------------------------- one try

func (e *engine) isPublic(a netip.Addr) bool {
	for _, p := range e.cfg.allowNets {
		if p.Contains(a) {
			return true
		}
	}
	return publicIPv4(a)
}

func (e *engine) filterIPs(ips []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range ips {
		if e.isPublic(a) {
			out = append(out, a)
		}
	}
	return out
}

func (e *engine) wantWWW(j *job) bool {
	return e.cfg.www && !j.ip.IsValid() && !strings.HasPrefix(j.domain, "www.")
}

func (e *engine) attempt(ctx context.Context, j *job) outcome {
	to := e.cfg.timeoutsFor(j.attempts)
	if j.ip.IsValid() {
		if !e.isPublic(j.ip) {
			return outcome{reason: "private_ip", final: true, ip: j.ip.String()}
		}
		return e.probeHost(ctx, j.domain, []netip.Addr{j.ip}, j.attempts, to)
	}
	start := int(hashName(j.domain)%4096) + j.attempts
	dr := e.res.lookup(ctx, j.domain, start, to.dns)
	switch dr.kind {
	case dnsLocal:
		return outcome{local: true, localMsg: dr.msg}
	case dnsFail:
		return outcome{reason: dr.reason}
	case dnsNXDomain:
		return outcome{reason: "dns_nxdomain", final: true}
	case dnsNoData:
		if !e.wantWWW(j) {
			return outcome{reason: "dns_no_a_record", final: true}
		}
		w := e.tryWWW(ctx, j, nil, false, to, start)
		if w.alive || w.local {
			return w
		}
		if w.final {
			return outcome{reason: "dns_no_a_record", final: true}
		}
		return outcome{reason: "dns_no_a_record+" + w.reason, suspicious: w.suspicious}
	}
	ips := e.filterIPs(dr.ips)
	if len(ips) == 0 {
		return outcome{reason: "dns_private_ip", final: true, ip: dr.ips[0].String()}
	}
	o := e.probeHost(ctx, j.domain, ips, j.attempts, to)
	if o.alive || o.local || !e.wantWWW(j) || ctx.Err() != nil {
		return o
	}
	w := e.tryWWW(ctx, j, ips, o.connFail, to, start)
	if w.alive || w.local {
		return w
	}
	o.suspicious = o.suspicious || w.suspicious
	return o
}

// tryWWW checks www.<domain>. final=true means www gives a definite "no".
func (e *engine) tryWWW(ctx context.Context, j *job, apexIPs []netip.Addr, apexConnFail bool, to timeouts, start int) outcome {
	host := "www." + j.domain
	if len(host) > 253 {
		return outcome{reason: "www_too_long", final: true}
	}
	dr := e.res.lookup(ctx, host, start, to.dns)
	switch dr.kind {
	case dnsLocal:
		return outcome{local: true, localMsg: dr.msg}
	case dnsFail:
		return outcome{reason: "www_" + dr.reason}
	case dnsNXDomain, dnsNoData:
		return outcome{reason: "www_no_address", final: true}
	}
	ips := e.filterIPs(dr.ips)
	if len(ips) == 0 {
		return outcome{reason: "www_private_ip", final: true}
	}
	if apexConnFail && subsetOf(ips, apexIPs) {
		return outcome{reason: "www_same_ips", final: true} // nothing new to try
	}
	o := e.probeHost(ctx, host, ips, j.attempts, to)
	if !o.alive {
		o.reason = "www_" + o.reason
	}
	return o
}

func subsetOf(a, b []netip.Addr) bool {
	for _, x := range a {
		found := false
		for _, y := range b {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (e *engine) probeHost(ctx context.Context, host string, ips []netip.Addr, attempt int, to timeouts) outcome {
	pr := e.prb.probe(ctx, host, ips, attempt, to, true)
	if pr.alive {
		o := outcome{alive: true, code: pr.code, url: pr.scheme + "://" + host + "/", ip: pr.ip.String()}
		if pr.nonHTTP {
			o.reason = "non_http_reply"
		}
		return o
	}
	if pr.local {
		return outcome{local: true, localMsg: pr.localMsg}
	}
	o := outcome{reason: pr.reason, connFail: pr.connFail, suspicious: pr.suspicious}
	if pr.ip.IsValid() {
		o.ip = pr.ip.String()
	}
	return o
}

// ---------------------------------------------------------------- canaries

// canaryRound checks a few always-up sites through the same DNS and HTTP code.
// If most of them fail, the problem is on our side.
func (e *engine) canaryRound(ctx context.Context) (bool, string) {
	list := append([]string(nil), e.cfg.canaries...)
	rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	if len(list) > 3 {
		list = list[:3]
	}
	type res struct {
		host string
		why  string
	}
	ch := make(chan res, len(list))
	for _, h := range list {
		go func(h string) { ch <- res{h, e.checkCanary(ctx, h)} }(h)
	}
	good := 0
	var bad []string
	for range list {
		r := <-ch
		if r.why == "" {
			good++
		} else {
			bad = append(bad, r.host+": "+r.why)
		}
	}
	detail := fmt.Sprintf("%d/%d canary sites answered", good, len(list))
	if len(bad) > 0 {
		detail += " (" + strings.Join(bad, "; ") + ")"
	}
	return good >= len(list)/2+1, detail
}

func (e *engine) checkCanary(ctx context.Context, host string) string {
	to := timeouts{dns: 4 * time.Second, connect: 6 * time.Second, tls: 6 * time.Second, read: 8 * time.Second}
	dr := e.res.lookup(ctx, host, rand.IntN(4096), to.dns)
	switch dr.kind {
	case dnsLocal:
		return dr.msg
	case dnsOK:
	default:
		return "DNS lookup failed (" + dashKind(dr) + ")"
	}
	ips := e.filterIPs(dr.ips)
	if len(ips) == 0 {
		return "resolves to a private IP"
	}
	pr := e.prb.probe(ctx, host, ips, 0, to, false)
	if pr.alive {
		return ""
	}
	if pr.local {
		return pr.localMsg
	}
	return pr.reason
}

func dashKind(r dnsResult) string {
	switch r.kind {
	case dnsNXDomain:
		return "NXDOMAIN"
	case dnsNoData:
		return "no A record"
	}
	return r.reason
}

func (e *engine) waitNetwork(ctx context.Context) error {
	for i := 0; ; i++ {
		ok, detail := e.canaryRound(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ok {
			e.logf("network self-test OK: %s", detail)
			return nil
		}
		e.logf("network self-test FAILED: %s; retrying in 5s", detail)
		if i == 2 {
			e.logf("hint: check this machine's internet access and the -resolvers list. " +
				"(-canary off skips this safety check, not recommended)")
		}
		sleepCtx(ctx, 5*time.Second)
	}
}

func (e *engine) canaryLoop(ctx context.Context) {
	for ctx.Err() == nil {
		start := time.Now()
		ok, detail := e.canaryRound(ctx)
		if ctx.Err() != nil {
			return
		}
		if ok {
			if e.gate.unblock(blockCanary) {
				e.logf("network OK again (%s): resuming", detail)
			}
			if e.gate.isOpen() {
				e.settle(start)
			}
			sleepCtx(ctx, e.cfg.canaryEvery)
		} else {
			if e.gate.block(blockCanary) {
				e.logf("NETWORK PROBLEM on this machine: %s\n"+
					"         All checks are paused until it works again; checks running right now will be repeated.", detail)
			}
			sleepCtx(ctx, 3*time.Second)
		}
	}
}

// settleLoop is used instead of canaryLoop when canaries are off.
func (e *engine) settleLoop(ctx context.Context) {
	for ctx.Err() == nil {
		sleepCtx(ctx, 2*time.Second)
		if e.gate.isOpen() {
			e.settle(time.Now().Add(-2 * time.Second))
		}
	}
}

// conntrackLoop watches the Linux connection-tracking table. When it is full
// the kernel silently drops new connections, which would look like dead sites.
func (e *engine) conntrackLoop(ctx context.Context) {
	const base = "/proc/sys/net/netfilter/"
	if _, err := os.Stat(base + "nf_conntrack_max"); err != nil {
		return
	}
	for ctx.Err() == nil {
		mx, cnt := readProcInt(base+"nf_conntrack_max"), readProcInt(base+"nf_conntrack_count")
		if mx > 0 && cnt >= 0 {
			if cnt*10 >= mx*9 {
				if e.gate.block(blockConntrack) {
					e.logf("WARNING: Linux connection-tracking table is almost full (%d of %d). New connections "+
						"would be silently dropped, so checks are paused until it drains. Fix: sudo ./setup-vps.sh", cnt, mx)
				}
			} else if cnt*4 <= mx*3 {
				if e.gate.unblock(blockConntrack) {
					e.logf("connection-tracking table OK again (%d of %d): resuming", cnt, mx)
				}
			}
		}
		sleepCtx(ctx, time.Second)
	}
}

func readProcInt(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return -1
	}
	return v
}

// ---------------------------------------------------------------- output

func (e *engine) writeLoop(w *outFiles, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	failed := false
	for {
		select {
		case r, ok := <-e.out:
			if !ok {
				if !failed {
					if err := w.flush(); err != nil {
						e.writeErr.Store(err)
					}
				}
				return
			}
			if failed {
				continue
			}
			if err := w.write(r); err != nil {
				failed = true
				e.writeFailed(err)
				continue
			}
			e.st.add(r)
		case <-t.C:
			if !failed {
				if err := w.flush(); err != nil {
					failed = true
					e.writeFailed(err)
				}
			}
		}
	}
}

func (e *engine) writeFailed(err error) {
	e.writeErr.Store(err)
	e.logf("ERROR: cannot write results (%v). Stopping so nothing gets lost; free some disk space and run the same command again.", err)
	e.cancel()
}

func (e *engine) progressLoop(ctx context.Context, total int64) {
	t := time.NewTicker(e.cfg.progressEvery)
	defer t.Stop()
	prev, prevT := e.st.done.Load(), time.Now()
	var avg float64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		d := e.st.done.Load()
		rate := float64(d-prev) / now.Sub(prevT).Seconds()
		if avg == 0 {
			avg = rate
		} else {
			avg = 0.85*avg + 0.15*rate
		}
		prev, prevT = d, now
		eta := "-"
		if avg > 0.01 && total > d {
			eta = fmtDur(time.Duration(float64(total-d) / avg * float64(time.Second)))
		}
		pct := 100.0
		if total > 0 {
			pct = 100 * float64(d) / float64(total)
		}
		state := ""
		if !e.gate.isOpen() {
			state = " | PAUSED (see message above)"
		}
		e.logf("%s/%s (%.2f%%) | alive %s | dead %s | %.0f/s | checking %d | waiting to retry %d | ETA %s%s",
			commas(d), commas(total), pct, commas(e.st.alive.Load()), commas(e.st.dead.Load()), rate,
			e.active.Load(), e.retry.n.Load()+int64(e.deadWaiting()), eta, state)
	}
}

func fmtDur(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d / time.Hour)
	m := int(d % time.Hour / time.Minute)
	s := int(d % time.Minute / time.Second)
	if h > 0 {
		return fmt.Sprintf("%dh%02dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func commas(n int64) string {
	s := strconv.FormatInt(n, 10)
	if n < 0 {
		return s
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}
