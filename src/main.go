// alivecheck: check which domains in a list are alive.
// A domain is ALIVE if a web server sends back any HTTP reply (200, 301, 403,
// 500, ... all count) on https:// or http://.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "1.0.1"

type config struct {
	input, outDir string
	concurrency   int
	rate          float64
	timeout       time.Duration
	readTimeout   time.Duration
	dnsTimeout    time.Duration
	retries       int
	retryDelay    time.Duration
	resolvers     []string
	www           bool
	canaries      []string
	canaryEvery   time.Duration
	userAgent     string
	perIP         int
	maxIPs        int
	stagger       time.Duration
	progressEvery time.Duration
	httpPort      int
	httpsPort     int
	allowNets     []netip.Prefix
}

// timeoutsFor grows the timeouts on each retry: 1x, 1.5x, 2x (max).
func (c *config) timeoutsFor(attempt int) timeouts {
	f := 1 + 0.5*float64(attempt)
	if f > 2 {
		f = 2
	}
	s := func(d time.Duration) time.Duration { return time.Duration(float64(d) * f) }
	return timeouts{dns: s(c.dnsTimeout), connect: s(c.timeout), tls: s(c.timeout), read: s(c.readTimeout)}
}

const (
	defaultUA        = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	defaultResolvers = "8.8.8.8,1.1.1.1,8.8.4.4,1.0.0.1"
	defaultCanaries  = "www.google.com,www.cloudflare.com,www.microsoft.com,www.amazon.com,www.wikipedia.org,www.apple.com"
)

const usageText = `alivecheck %s - find out which domains are alive.
A domain is ALIVE when its web server sends back ANY HTTP reply (200, 301,
403, 500 ... all count) on https:// or http://. Everything else is DEAD,
with the reason.

Usage:
  alivecheck -i domains.txt [-o results] [options]

Files written to the -o folder:
  alive.txt     alive domains, one per line
  dead.txt      dead domains + reason
  unknown.txt   domains that could not be checked because of a problem on
                this machine (normally empty)
  results.tsv   every domain: line, domain, verdict, http code, url, ip,
                reason, tries, time
  summary.txt   totals

Stop any time with Ctrl+C (or if the VPS reboots). Run the exact same
command again and it continues where it stopped; nothing is lost or doubled.

Options:
`

func parseFlags(args []string) (*config, error) {
	c := &config{}
	fs := flag.NewFlagSet("alivecheck", flag.ContinueOnError)
	fs.StringVar(&c.input, "i", "", "input file, one domain per line (required)")
	fs.StringVar(&c.outDir, "o", "results", "output folder (same folder again = resume)")
	fs.IntVar(&c.concurrency, "c", 2000, "domains checked at the same time")
	fs.Float64Var(&c.rate, "rate", 500, "max checks started per second (0 = no limit)")
	fs.DurationVar(&c.timeout, "timeout", 8*time.Second, "connect / TLS timeout on the first try (retries use up to 2x)")
	fs.DurationVar(&c.readTimeout, "read-timeout", 15*time.Second, "wait for the HTTP reply on the first try (retries use up to 2x)")
	fs.DurationVar(&c.dnsTimeout, "dns-timeout", 5*time.Second, "timeout of one DNS query")
	fs.IntVar(&c.retries, "retries", 2, "extra tries, spread out in time, before a domain is called dead")
	fs.DurationVar(&c.retryDelay, "retry-delay", 2*time.Minute, "wait before the 1st retry (2nd waits 2x, ...)")
	resolvers := fs.String("resolvers", defaultResolvers, "DNS resolvers: comma list of ip or ip:port, or a file with one per line")
	fs.BoolVar(&c.www, "www", true, "if the bare domain fails, also try www.<domain>")
	canary := fs.String("canary", defaultCanaries, `always-up sites used to notice problems on YOUR side ("off" disables)`)
	fs.DurationVar(&c.canaryEvery, "canary-interval", 10*time.Second, "how often the canary sites are checked")
	fs.StringVar(&c.userAgent, "ua", defaultUA, "User-Agent header")
	fs.IntVar(&c.perIP, "per-ip", 16, "max simultaneous connections to one IP (shared hosting, parking)")
	fs.IntVar(&c.maxIPs, "max-ips", 2, "IP addresses tried per domain per try (rotates between tries)")
	fs.DurationVar(&c.stagger, "stagger", 2*time.Second, "start http:// when https:// has not answered after this long")
	fs.DurationVar(&c.progressEvery, "progress", 10*time.Second, "progress line interval")
	fs.IntVar(&c.httpPort, "http-port", 80, "advanced/testing: port used for http://")
	fs.IntVar(&c.httpsPort, "https-port", 443, "advanced/testing: port used for https://")
	allow := fs.String("allow-ips", "", "advanced/testing: comma list of CIDRs to treat as public (e.g. 127.0.0.0/8)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), usageText, version)
		fs.PrintDefaults()
		fmt.Fprintf(fs.Output(), "\nExample:\n  alivecheck -i domains.txt -o results\n")
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if *showVersion {
		fmt.Println("alivecheck", version)
		os.Exit(0)
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q (flags go before, e.g. -i domains.txt)", fs.Arg(0))
	}
	if c.input == "" {
		fs.Usage()
		return nil, errors.New("missing -i <file>")
	}
	if c.concurrency < 1 || c.retries < 0 || c.maxIPs < 1 || c.timeout <= 0 || c.readTimeout <= 0 || c.dnsTimeout <= 0 {
		return nil, errors.New("-c, -max-ips and timeouts must be positive, -retries must be >= 0")
	}
	var err error
	if c.resolvers, err = parseResolvers(*resolvers); err != nil {
		return nil, err
	}
	if s := strings.TrimSpace(*canary); s != "" && s != "off" && s != "none" {
		for _, h := range strings.Split(s, ",") {
			if h = strings.TrimSpace(h); h != "" {
				c.canaries = append(c.canaries, strings.ToLower(h))
			}
		}
	}
	for _, s := range strings.Split(*allow, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("-allow-ips: %v", err)
		}
		c.allowNets = append(c.allowNets, p)
	}
	return c, nil
}

func parseResolvers(v string) ([]string, error) {
	var items []string
	if b, err := os.ReadFile(v); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				items = append(items, l)
			}
		}
	} else {
		items = strings.Split(v, ",")
	}
	var out []string
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			s = netip.AddrPortFrom(ip, 53).String()
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, fmt.Errorf("bad resolver %q (use an IP like 8.8.8.8 or 8.8.8.8:53)", s)
		}
		out = append(out, ap.String())
	}
	if len(out) == 0 {
		return nil, errors.New("no DNS resolvers given")
	}
	return out, nil
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(2)
	}
	os.Exit(run(cfg))
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05")+" "+format+"\n", a...)
}

func run(cfg *config) int {
	fail := func(err error) int {
		logf("ERROR: %v", err)
		return 1
	}
	if err := os.MkdirAll(cfg.outDir, 0o755); err != nil {
		return fail(err)
	}
	lock, err := os.OpenFile(filepath.Join(cfg.outDir, ".lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return fail(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(fmt.Errorf("another alivecheck is already writing to %s", cfg.outDir))
	}

	rs, err := loadResults(filepath.Join(cfg.outDir, "results.tsv"))
	if err != nil {
		return fail(fmt.Errorf("reading earlier results: %v", err))
	}
	if rs.truncated > 0 {
		logf("removed a half-written last line from results.tsv (%d bytes); that domain will be checked again", rs.truncated)
	}
	if rs.badLines > 0 {
		logf("WARNING: %d unreadable/duplicate lines in results.tsv were ignored", rs.badLines)
	}
	total, already, err := scanInput(cfg.input, rs.done)
	if err != nil {
		return fail(err)
	}
	if err := rebuildLists(cfg.outDir); err != nil {
		return fail(err)
	}

	st := &stats{reasons: rs.reasons}
	st.done.Store(already)
	st.alive.Store(rs.alive)
	st.dead.Store(rs.dead)
	st.unknown.Store(rs.unknown)

	logf("alivecheck %s | %s domains in %s", version, commas(total), cfg.input)
	if already > 0 {
		logf("resuming: %s already done in %s, %s left", commas(already), cfg.outDir, commas(total-already))
	}
	preflight(cfg)
	logf("settings: -c %d -rate %g -timeout %s -read-timeout %s -retries %d -retry-delay %s -www=%v | resolvers %s | canaries %d",
		cfg.concurrency, cfg.rate, cfg.timeout, cfg.readTimeout, cfg.retries, cfg.retryDelay, cfg.www,
		strings.Join(cfg.resolvers, " "), len(cfg.canaries))

	started := time.Now()
	if already == total {
		logf("nothing left to check")
		writeSummary(cfg, st, total, started, false, 0, 0, 0)
		return 0
	}

	e := newEngine(cfg, logf, st)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.cancel = cancel

	var interrupted bool
	var imu sync.Mutex
	sig := make(chan os.Signal, 2)
	// Under nohup (or as a background job) SIGHUP/SIGINT are ignored on
	// purpose. Asking to be notified would switch them back on and the run
	// would stop when the terminal closes, so leave ignored signals alone.
	sigs := []os.Signal{syscall.SIGTERM}
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGHUP} {
		if !signal.Ignored(s) {
			sigs = append(sigs, s)
		}
	}
	signal.Notify(sig, sigs...)
	go func() {
		<-sig
		imu.Lock()
		interrupted = true
		imu.Unlock()
		logf("stopping... progress is saved; run the same command again to continue")
		cancel()
		<-sig
		logf("forced exit")
		os.Exit(130)
	}()

	out, err := openOutputs(cfg.outDir)
	if err != nil {
		return fail(err)
	}
	wdone := make(chan struct{})
	go e.writeLoop(out, wdone)

	if e.canaryOn {
		logf("checking that this machine's own network works (canary sites)...")
		if err := e.waitNetwork(ctx); err != nil {
			close(e.out)
			<-wdone
			out.close()
			return 130
		}
	} else {
		logf("WARNING: canaries are off; a network problem on this machine could make live domains look dead")
	}

	bg, bgCancel := context.WithCancel(ctx)
	var mon, settlers sync.WaitGroup
	start := func(wg *sync.WaitGroup, f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(bg) }()
	}
	start(&mon, e.retry.run)
	start(&mon, e.conntrackLoop)
	start(&mon, e.prb.seen.cleanup)
	start(&mon, e.prb.neg.cleanup)
	start(&mon, func(c context.Context) { e.progressLoop(c, total) })
	if e.canaryOn {
		start(&settlers, e.canaryLoop)
	} else {
		start(&settlers, e.settleLoop)
	}

	var workers sync.WaitGroup
	for i := 0; i < cfg.concurrency; i++ {
		workers.Add(1)
		go func() { defer workers.Done(); e.worker(ctx) }()
	}
	var feedErr error
	settlers.Add(1)
	go func() {
		defer settlers.Done()
		if err := e.feed(ctx, cfg.input, rs.done); err != nil && !errors.Is(err, context.Canceled) {
			feedErr = err
			cancel()
		}
	}()

	select {
	case <-e.allDone:
	case <-ctx.Done():
	}
	bgCancel()
	cancel()
	workers.Wait()
	settlers.Wait()
	mon.Wait()
	close(e.out)
	<-wdone
	if err := out.close(); err != nil {
		e.writeErr.Store(err)
	}

	if feedErr != nil {
		return fail(feedErr)
	}
	if v := e.writeErr.Load(); v != nil {
		return fail(fmt.Errorf("writing results: %v", v))
	}
	imu.Lock()
	stopped := interrupted
	imu.Unlock()
	writeSummary(cfg, st, total, started, stopped, e.tries.Load(), e.discarded.Load(), e.localErrs.Load())
	if stopped {
		return 130
	}
	return 0
}

// preflight warns about (and where possible fixes) machine limits that make
// mass checking lose results.
func preflight(cfg *config) {
	var rl syscall.Rlimit
	need := uint64(cfg.concurrency)*3 + 256
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) == nil && rl.Cur < need {
		rl.Cur = min(need, rl.Max)
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl)
		syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl)
		if rl.Cur < need {
			c := int((rl.Cur - min(rl.Cur, 256)) / 3)
			if c < 10 {
				c = 10
			}
			logf("WARNING: this machine allows only %d open files, too few for -c %d. Using -c %d. "+
				"Fix: sudo ./setup-vps.sh, then log out and in again.", rl.Cur, cfg.concurrency, c)
			cfg.concurrency = c
		}
	}
	if mx := readProcInt("/proc/sys/net/netfilter/nf_conntrack_max"); mx > 0 && mx < 262144 {
		logf("NOTE: Linux connection tracking is on with a small table (nf_conntrack_max=%d). "+
			"The tool pauses when it gets full, which slows things down. Fix: sudo ./setup-vps.sh", mx)
	}
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		f := strings.Fields(string(b))
		if len(f) == 2 {
			lo, _ := strconv.Atoi(f[0])
			hi, _ := strconv.Atoi(f[1])
			if hi-lo < 20000 {
				logf("NOTE: only %d local ports available; sudo ./setup-vps.sh widens the range", hi-lo)
			}
		}
	}
}

func writeSummary(cfg *config, st *stats, total int64, started time.Time, stopped bool, tries, discarded, localErrs int64) {
	var b strings.Builder
	done := st.done.Load()
	fmt.Fprintf(&b, "alivecheck %s summary (%s)\n", version, time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "input:        %s\n", cfg.input)
	fmt.Fprintf(&b, "this run:     %s", fmtDur(time.Since(started)))
	if tries > 0 {
		fmt.Fprintf(&b, ", %s tries", commas(tries))
	}
	if discarded > 0 {
		fmt.Fprintf(&b, " (%s repeated because of a problem on our side)", commas(discarded))
	}
	if localErrs > 0 {
		fmt.Fprintf(&b, ", %s local errors", commas(localErrs))
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "domains in input: %s\n", commas(total))
	fmt.Fprintf(&b, "with a result:    %s\n", commas(done))
	fmt.Fprintf(&b, "  ALIVE    %s\n", commas(st.alive.Load()))
	fmt.Fprintf(&b, "  DEAD     %s\n", commas(st.dead.Load()))
	st.mu.Lock()
	type kv struct {
		k string
		v int64
	}
	var rs []kv
	for k, v := range st.reasons {
		rs = append(rs, kv{k, v})
	}
	st.mu.Unlock()
	sort.Slice(rs, func(i, j int) bool { return rs[i].v > rs[j].v })
	for _, r := range rs {
		fmt.Fprintf(&b, "    %-12s %s\n", commas(r.v), r.k)
	}
	if u := st.unknown.Load(); u > 0 {
		fmt.Fprintf(&b, "  UNKNOWN  %s  (could not be checked because of a problem on this machine; run again to retry them)\n", commas(u))
	}
	b.WriteString("\n")
	switch {
	case done == total && st.unknown.Load() == 0:
		fmt.Fprintf(&b, "COMPLETE: all %s domains have a verdict, none skipped.\n", commas(total))
	case done == total:
		fmt.Fprintf(&b, "COMPLETE except %s UNKNOWN (see unknown.txt).\n", commas(st.unknown.Load()))
	case stopped:
		fmt.Fprintf(&b, "STOPPED EARLY: %s of %s done. Run the same command again to continue.\n", commas(done), commas(total))
	default:
		fmt.Fprintf(&b, "INCOMPLETE: %s of %s done. Run the same command again to continue.\n", commas(done), commas(total))
	}
	fmt.Fprintf(&b, "files: %s\n", filepath.Join(cfg.outDir, "{alive.txt, dead.txt, results.tsv}"))
	os.WriteFile(filepath.Join(cfg.outDir, "summary.txt"), []byte(b.String()), 0o644)
	fmt.Print("\n" + b.String())
}
