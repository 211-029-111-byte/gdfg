package main

// The scheduler (same design as alivecheck): every input domain ends in
// exactly one result line; failures are retried later with longer timeouts;
// nothing is called dead while this machine's own network has a problem.

import (
	"container/heap"
	"context"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxLocalErrs = 30
	maxSuspects  = 3
)

type verdict string

const (
	vMatch      verdict = "MATCH"
	vRedirect   verdict = "REDIRECT"
	vNoRedirect verdict = "NOREDIRECT"
	vDead       verdict = "DEAD"
	vUnknown    verdict = "UNKNOWN"
)

type job struct {
	line      int64
	domain    string
	ip        netip.Addr
	attempts  int
	localErrs int
	suspects  int
	notBefore time.Time
	hidx      int
}

type outcome struct {
	conclusive    bool    // a real answer that retrying won't change
	verdict       verdict // the answer (when conclusive)
	partial       verdict // what to record if every try ends like this one
	matchURL      string
	pattern       string
	via           string
	firstRedirect string
	finalURL      string
	finalCode     int
	note          string
	reason        string
	ip            string
	local         bool
	localMsg      string
	connFail      bool
	suspicious    bool
}

type result struct {
	line          int64
	domain        string
	verdict       verdict
	matchURL      string
	pattern       string
	via           string
	firstRedirect string
	finalURL      string
	finalCode     int
	note          string
	attempts      int
	at            time.Time
}

// ---------------------------------------------------------------- gate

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

var verdictOrder = []verdict{vMatch, vRedirect, vNoRedirect, vDead, vUnknown}

type stats struct {
	done atomic.Int64
	n    [5]atomic.Int64
}

func vIndex(v verdict) int {
	for i, x := range verdictOrder {
		if x == v {
			return i
		}
	}
	return 4
}

func (s *stats) add(v verdict) {
	s.done.Add(1)
	s.n[vIndex(v)].Add(1)
}

func (s *stats) get(v verdict) int64 { return s.n[vIndex(v)].Load() }

// ---------------------------------------------------------------- engine

type pendCand struct {
	j     *job
	o     outcome
	epoch int64
	end   time.Time
}

type engine struct {
	cfg      *config
	res      *resolver
	fx       *fetcher
	patterns []pattern
	gate     *gate
	pace     *pacer
	retry    *delayQueue
	fresh    chan *job
	out      chan *result
	st       *stats
	ui       *ui
	canaryOn bool
	cancel   context.CancelFunc

	pending  atomic.Int64
	feedDone atomic.Bool
	allDone  chan struct{}
	doneOnce sync.Once

	pendMu  sync.Mutex
	pendBuf []pendCand

	localUntil   atomic.Int64
	lastLocalLog atomic.Int64

	active    atomic.Int64
	tries     atomic.Int64
	discarded atomic.Int64
	localErrs atomic.Int64
	writeErr  atomic.Value
}

func newEngine(cfg *config, pats []pattern, st *stats, u *ui) *engine {
	e := &engine{
		cfg:      cfg,
		res:      &resolver{servers: cfg.resolvers},
		fx:       newFetcher(cfg),
		patterns: pats,
		gate:     newGate(),
		pace:     newPacer(cfg.rate),
		retry:    newDelayQueue(),
		fresh:    make(chan *job, 256),
		out:      make(chan *result, 4096),
		st:       st,
		ui:       u,
		canaryOn: len(cfg.canaries) > 0,
		allDone:  make(chan struct{}),
	}
	e.fx.epoch = e.gate.epoch.Load
	return e
}

func (e *engine) logf(format string, a ...any) { e.ui.warn(format, a...) }

func (e *engine) closeAllDone() { e.doneOnce.Do(func() { close(e.allDone) }) }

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
			return nil
		}
		name, ip, bad := jobName(line)
		e.pending.Add(1)
		j := &job{line: n, domain: name, ip: ip}
		if bad != "" {
			e.finish(j, outcome{note: bad}, vDead)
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
		case j = <-e.retry.out:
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
		return
	}
	switch {
	case o.local:
		j.localErrs++
		e.localErrs.Add(1)
		e.noteLocal(o.localMsg)
		if j.localErrs >= maxLocalErrs {
			o.note = "could not be checked: problem on this machine (" + o.localMsg + ")"
			e.finish(j, o, vUnknown)
			return
		}
		e.requeue(j, time.Duration(min(j.localErrs, 10))*2*time.Second)
	case o.conclusive:
		j.attempts++
		if o.verdict == vDead {
			e.addPending(j, o, ep)
		} else {
			e.finish(j, o, o.verdict)
		}
	default:
		if e.gate.epoch.Load() != ep || !e.gate.isOpen() {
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
		if j.attempts > e.cfg.retries {
			o.verdict = o.partial
			e.addPending(j, o, ep)
			return
		}
		e.requeue(j, e.cfg.retryDelay*time.Duration(j.attempts))
	}
}

func (e *engine) requeue(j *job, d time.Duration) {
	d += time.Duration(rand.Int64N(int64(d)/10 + 1))
	j.notBefore = time.Now().Add(d)
	e.retry.push(j)
}

func (e *engine) finish(j *job, o outcome, v verdict) {
	e.out <- &result{
		line: j.line, domain: j.domain, verdict: v, matchURL: o.matchURL, pattern: o.pattern, via: o.via,
		firstRedirect: o.firstRedirect, finalURL: o.finalURL, finalCode: o.finalCode, note: o.note,
		attempts: j.attempts, at: time.Now(),
	}
	if e.pending.Add(-1) == 0 && e.feedDone.Load() {
		e.closeAllDone()
	}
}

// addPending parks a result that involved a failure until the canaries prove
// our own network was fine around that time.
func (e *engine) addPending(j *job, o outcome, ep int64) {
	e.pendMu.Lock()
	e.pendBuf = append(e.pendBuf, pendCand{j: j, o: o, epoch: ep, end: time.Now()})
	e.pendMu.Unlock()
}

func (e *engine) settle(cutoff time.Time) {
	ep := e.gate.epoch.Load()
	var fin, again []pendCand
	e.pendMu.Lock()
	keep := e.pendBuf[:0]
	for _, d := range e.pendBuf {
		switch {
		case !d.end.Before(cutoff):
			keep = append(keep, d)
		case d.epoch == ep:
			fin = append(fin, d)
		default:
			again = append(again, d)
		}
	}
	for i := len(keep); i < len(e.pendBuf); i++ {
		e.pendBuf[i] = pendCand{}
	}
	e.pendBuf = keep
	e.pendMu.Unlock()
	for _, d := range fin {
		e.finish(d.j, d.o, d.o.verdict)
	}
	for _, d := range again {
		d.j.attempts--
		e.discarded.Add(1)
		e.requeue(d.j, time.Second)
	}
}

func (e *engine) pendingCount() int {
	e.pendMu.Lock()
	defer e.pendMu.Unlock()
	return len(e.pendBuf)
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
		e.logf("problem on THIS machine, not the website: %s. Pausing 2s and repeating those checks (nothing is skipped). If this keeps showing, lower -c.", msg)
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

func deadFinal(note string) outcome {
	return outcome{conclusive: true, verdict: vDead, note: note}
}

func (e *engine) attempt(ctx context.Context, j *job) outcome {
	to := e.cfg.timeoutsFor(j.attempts)
	start := int(hashName(j.domain)%4096) + j.attempts
	hc := newHostCache(e.res, start, to.dns)
	var ips []netip.Addr
	if j.ip.IsValid() {
		if !e.isPublic(j.ip) {
			return deadFinal("private_ip")
		}
		ips = []netip.Addr{j.ip}
	} else {
		dr := hc.lookup(ctx, j.domain)
		switch dr.kind {
		case dnsLocal:
			return outcome{local: true, localMsg: dr.msg}
		case dnsFail:
			return outcome{partial: vDead, reason: dr.reason, note: dr.reason}
		case dnsNXDomain:
			return deadFinal("dns_nxdomain")
		case dnsNoData:
			if !e.wantWWW(j) {
				return deadFinal("dns_no_a_record")
			}
			w, final := e.tryWWW(ctx, j, nil, false, to, hc)
			if w.conclusive || w.local {
				return w
			}
			if final {
				return deadFinal("dns_no_a_record")
			}
			w.note = addNote("dns_no_a_record", w.note)
			return w
		}
		ips = e.filterIPs(dr.ips)
		if len(ips) == 0 {
			return deadFinal("dns_private_ip")
		}
		hc.seed(j.domain, ips)
	}
	hr := e.checkHost(ctx, j.domain, j.attempts, to, hc)
	if hr.kind != hrNoResp || !e.wantWWW(j) || ctx.Err() != nil {
		return hostOutcome(hr)
	}
	w, _ := e.tryWWW(ctx, j, ips, hr.connFail, to, hc)
	if w.conclusive || w.local {
		return w
	}
	o := hostOutcome(hr)
	o.suspicious = o.suspicious || w.suspicious
	return o
}

// tryWWW checks www.<domain> when the bare domain gave nothing.
// final=true: www has no address either (a definite "no").
func (e *engine) tryWWW(ctx context.Context, j *job, apexIPs []netip.Addr, apexConnFail bool, to timeouts, hc *hostCache) (outcome, bool) {
	host := "www." + j.domain
	if len(host) > 253 {
		return outcome{}, true
	}
	dr := hc.lookup(ctx, host)
	switch dr.kind {
	case dnsLocal:
		return outcome{local: true, localMsg: dr.msg}, false
	case dnsFail:
		return outcome{partial: vDead, reason: "www " + dr.reason}, false
	case dnsNXDomain, dnsNoData:
		return outcome{}, true
	}
	ips := e.filterIPs(dr.ips)
	if len(ips) == 0 || (apexConnFail && subsetOf(ips, apexIPs)) {
		return outcome{}, true
	}
	hc.seed(host, ips)
	o := hostOutcome(e.checkHost(ctx, host, j.attempts, to, hc))
	if o.conclusive {
		o.note = addNote("checked www."+j.domain+" (the bare domain did not answer)", o.note)
	}
	return o, false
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

// ---------------------------------------------------------------- canaries

func (e *engine) canaryRound(ctx context.Context) (bool, string) {
	list := append([]string(nil), e.cfg.canaries...)
	rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	if len(list) > 3 {
		list = list[:3]
	}
	type res struct{ host, why string }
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
	detail := itoa(good) + "/" + itoa(len(list)) + " always-up sites answered"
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
	case dnsNXDomain:
		return "DNS says it does not exist"
	default:
		return "DNS lookup failed (" + dr.reason + ")"
	}
	ips := e.filterIPs(dr.ips)
	if len(ips) == 0 {
		return "resolves to a private IP"
	}
	why := ""
	for _, scheme := range []string{"https", "http"} {
		r := e.fx.fetch(ctx, &url.URL{Scheme: scheme, Host: host, Path: "/"}, ips, 0, to, false, false)
		if r.ok {
			return ""
		}
		if r.local {
			return r.localMsg
		}
		why = addNote(why, scheme+" "+r.reason)
	}
	return why
}

func (e *engine) waitNetwork(ctx context.Context) error {
	for i := 0; ; i++ {
		ok, detail := e.canaryRound(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ok {
			e.ui.info("network self-test OK: %s", detail)
			return nil
		}
		e.logf("network self-test FAILED: %s; retrying in 5s", detail)
		if i == 2 {
			e.logf("hint: check this machine's internet access and the -resolvers list (-canary off skips this check, not recommended)")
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
				e.ui.info("network OK again (%s): resuming", detail)
			}
			if e.gate.isOpen() {
				e.settle(start)
			}
			sleepCtx(ctx, e.cfg.canaryEvery)
		} else {
			if e.gate.block(blockCanary) {
				e.logf("NETWORK PROBLEM on this machine: %s. Everything is paused until it works again; checks that were running will be repeated.", detail)
			}
			sleepCtx(ctx, 3*time.Second)
		}
	}
}

func (e *engine) settleLoop(ctx context.Context) {
	for ctx.Err() == nil {
		sleepCtx(ctx, 2*time.Second)
		if e.gate.isOpen() {
			e.settle(time.Now().Add(-2 * time.Second))
		}
	}
}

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
					e.logf("Linux connection-tracking table almost full (%d of %d); new connections would be silently dropped, so checks are paused until it drains. Fix: sudo bash install-redcheck.sh (tunes it)", cnt, mx)
				}
			} else if cnt*4 <= mx*3 {
				if e.gate.unblock(blockConntrack) {
					e.ui.info("connection-tracking table OK again (%d of %d): resuming", cnt, mx)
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
			e.st.add(r.verdict)
			if r.verdict == vMatch {
				e.ui.match(r)
			}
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
	e.ui.errorf("cannot write results (%v). Stopping so nothing gets lost; free some disk space and run the same command again.", err)
	e.cancel()
}

func (e *engine) snapshot() snapshot {
	return snapshot{
		done:       e.st.done.Load(),
		match:      e.st.get(vMatch),
		redirect:   e.st.get(vRedirect),
		noredirect: e.st.get(vNoRedirect),
		dead:       e.st.get(vDead),
		unknown:    e.st.get(vUnknown),
		active:     e.active.Load(),
		waiting:    e.retry.n.Load() + int64(e.pendingCount()),
		paused:     !e.gate.isOpen(),
	}
}
