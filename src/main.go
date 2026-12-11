// redcheck: find the sites in a domain list that redirect to one of your paths
// (for example /home/index.php). Matching redirect URLs go to redpath.txt.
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
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "1.0.0"

type config struct {
	input, outDir, patternsSrc string
	concurrency                int
	rate                       float64
	timeout                    time.Duration
	readTimeout                time.Duration
	dnsTimeout                 time.Duration
	retries                    int
	retryDelay                 time.Duration
	maxHops                    int
	bodyLimit                  int
	resolvers                  []string
	www                        bool
	canaries                   []string
	canaryEvery                time.Duration
	userAgent                  string
	perIP                      int
	maxIPs                     int
	progressEvery              time.Duration
	plain, ascii               bool
	httpPort, httpsPort        int
	allowNets                  []netip.Prefix
}

// timeoutsFor grows the timeouts on each retry: 1x, 1.5x, 2x (max).
func (c *config) timeoutsFor(attempt int) timeouts {
	f := min(1+0.5*float64(attempt), 2)
	s := func(d time.Duration) time.Duration { return time.Duration(float64(d) * f) }
	return timeouts{dns: s(c.dnsTimeout), connect: s(c.timeout), tls: s(c.timeout), read: s(c.readTimeout)}
}

const (
	defaultUA        = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	defaultResolvers = "8.8.8.8,1.1.1.1,8.8.4.4,1.0.0.1"
	defaultCanaries  = "www.google.com,www.cloudflare.com,www.microsoft.com,www.amazon.com,www.wikipedia.org,www.apple.com"
)

const usageText = `redcheck %s - find the sites that redirect to one of your paths.

Every domain is opened over https:// and http://, every redirect is followed
(HTTP 301/302/303/307/308, Refresh header, <meta> refresh, JavaScript), and
each redirect target is compared with the paths in urls.txt. Matching redirect
URLs are printed and saved to redpath.txt.

Usage:
  redcheck -i domains.txt [-p urls.txt] [-o redcheck-results] [options]

urls.txt, one path per line:
  /home/index.php    that path (query string ignored); a folder like
                     /wordpress also matches /wordpress/ and below it
  /*/index.php       * is a wildcard
  index.php          no leading /: anywhere in the path
  https://x.com/new  the redirect URL starts with this
  Paths can also be given directly: -p /home/index.php,/wordpress

Files in the -o folder:
  redpath.txt   the matching redirect URLs, one per line
  all.tsv       every domain: verdict, matched URL, path, redirect type,
                first redirect, final URL + code, notes
  summary.txt   totals
Stop any time with Ctrl+C; run the same command again to continue.

Options:
`

func parseFlags(args []string) (*config, error) {
	c := &config{}
	fs := flag.NewFlagSet("redcheck", flag.ContinueOnError)
	fs.StringVar(&c.input, "i", "", "domain list, one per line (required)")
	fs.StringVar(&c.patternsSrc, "p", "urls.txt", "paths to look for: a file with one per line, or a comma list")
	fs.StringVar(&c.outDir, "o", "redcheck-results", "output folder (same folder again = resume)")
	fs.IntVar(&c.concurrency, "c", 2000, "domains checked at the same time")
	fs.Float64Var(&c.rate, "rate", 500, "max domain checks started per second (0 = no limit)")
	fs.DurationVar(&c.timeout, "timeout", 8*time.Second, "connect / TLS timeout on the first try (retries use up to 2x)")
	fs.DurationVar(&c.readTimeout, "read-timeout", 15*time.Second, "wait for the HTTP reply on the first try (retries use up to 2x)")
	fs.DurationVar(&c.dnsTimeout, "dns-timeout", 5*time.Second, "timeout of one DNS query")
	fs.IntVar(&c.retries, "retries", 2, "extra tries, spread out in time, before giving up on a domain")
	fs.DurationVar(&c.retryDelay, "retry-delay", 2*time.Minute, "wait before the 1st retry (2nd waits 2x, ...)")
	fs.IntVar(&c.maxHops, "hops", 10, "max redirects followed per chain")
	fs.IntVar(&c.bodyLimit, "body", 16384, "bytes of a page read to find <meta>/JavaScript redirects (0 = HTTP redirects only)")
	resolvers := fs.String("resolvers", defaultResolvers, "DNS resolvers: comma list of ip or ip:port, or a file with one per line")
	fs.BoolVar(&c.www, "www", true, "if the bare domain does not answer, also try www.<domain>")
	canary := fs.String("canary", defaultCanaries, `always-up sites used to notice problems on YOUR side ("off" disables)`)
	fs.DurationVar(&c.canaryEvery, "canary-interval", 10*time.Second, "how often the always-up sites are checked")
	fs.StringVar(&c.userAgent, "ua", defaultUA, "User-Agent header")
	fs.IntVar(&c.perIP, "per-ip", 16, "max simultaneous connections to one IP (shared hosting, parking)")
	fs.IntVar(&c.maxIPs, "max-ips", 2, "IP addresses tried per request (rotates between tries)")
	fs.DurationVar(&c.progressEvery, "progress", 10*time.Second, "progress line interval when not in a terminal")
	fs.BoolVar(&c.plain, "plain", false, "no live progress bar: print plain progress lines")
	fs.BoolVar(&c.ascii, "ascii", false, "only plain ASCII characters on screen")
	fs.IntVar(&c.httpPort, "http-port", 80, "advanced/testing: port used for http://")
	fs.IntVar(&c.httpsPort, "https-port", 443, "advanced/testing: port used for https://")
	allow := fs.String("allow-ips", "", "advanced/testing: comma list of CIDRs to treat as public")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), usageText, version)
		fs.PrintDefaults()
		fmt.Fprintf(fs.Output(), "\nExample:\n  redcheck -i domains.txt -p urls.txt\n")
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if *showVersion {
		fmt.Println("redcheck", version)
		os.Exit(0)
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q (flags go before, e.g. -i domains.txt)", fs.Arg(0))
	}
	if c.input == "" {
		fs.Usage()
		return nil, errors.New("missing -i <domain list>")
	}
	if c.concurrency < 1 || c.retries < 0 || c.maxIPs < 1 || c.maxHops < 1 || c.bodyLimit < 0 ||
		c.timeout <= 0 || c.readTimeout <= 0 || c.dnsTimeout <= 0 {
		return nil, errors.New("-c, -hops, -max-ips and timeouts must be positive; -retries and -body must be >= 0")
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
		if s = strings.TrimSpace(s); s == "" {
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

func run(cfg *config) int {
	u := newUI(cfg.plain, cfg.ascii, cfg.progressEvery)
	fail := func(err error) int {
		u.errorf("%v", err)
		return 1
	}
	pats, err := loadPatterns(cfg.patternsSrc)
	if err != nil {
		return fail(fmt.Errorf("%v\n  Make a file with one path per line (e.g. /home/index.php) and pass it with -p, or use -p /home/index.php,/wordpress", err))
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
		return fail(fmt.Errorf("another redcheck is already writing to %s", cfg.outDir))
	}
	rs, err := loadResults(filepath.Join(cfg.outDir, "all.tsv"))
	if err != nil {
		return fail(fmt.Errorf("reading earlier results: %v", err))
	}
	total, already, err := scanInput(cfg.input, rs.done)
	if err != nil {
		return fail(err)
	}
	if err := rebuildMatches(cfg.outDir); err != nil {
		return fail(err)
	}
	st := &stats{}
	st.done.Store(already)
	for v, n := range rs.counts {
		st.n[vIndex(v)].Store(n)
	}

	banner(u, cfg, pats, total, already)
	if rs.truncated > 0 {
		u.info("removed a half-written last line from all.tsv (%d bytes); that domain will be checked again", rs.truncated)
	}
	preflight(u, cfg)
	started := time.Now()
	if already == total {
		u.info("nothing left to check")
		summary(u, cfg, st, total, started, false)
		return 0
	}

	e := newEngine(cfg, pats, st, u)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.cancel = cancel

	var interrupted bool
	var imu sync.Mutex
	sig := make(chan os.Signal, 2)
	sigs := []os.Signal{syscall.SIGTERM}
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGHUP} {
		if !signal.Ignored(s) { // keep nohup / background jobs working
			sigs = append(sigs, s)
		}
	}
	signal.Notify(sig, sigs...)
	go func() {
		<-sig
		imu.Lock()
		interrupted = true
		imu.Unlock()
		u.warn("stopping... progress is saved; run the same command again to continue")
		cancel()
		<-sig
		u.restore()
		os.Exit(130)
	}()

	out, err := openOutputs(cfg.outDir)
	if err != nil {
		return fail(err)
	}
	wdone := make(chan struct{})
	go e.writeLoop(out, wdone)

	if e.canaryOn {
		u.info("checking that this machine's own network works...")
		if err := e.waitNetwork(ctx); err != nil {
			close(e.out)
			<-wdone
			out.close()
			return 130
		}
	} else {
		u.warn("network watchdog is off: a problem on this machine could hide redirects")
	}

	bg, bgCancel := context.WithCancel(ctx)
	var mon, settlers sync.WaitGroup
	start := func(wg *sync.WaitGroup, f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(bg) }()
	}
	start(&mon, e.retry.run)
	start(&mon, e.conntrackLoop)
	start(&mon, e.fx.cleanup)
	if e.canaryOn {
		start(&settlers, e.canaryLoop)
	} else {
		start(&settlers, e.settleLoop)
	}
	u.start(e.snapshot, total, started)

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
	u.stop()

	if feedErr != nil {
		return fail(feedErr)
	}
	if v := e.writeErr.Load(); v != nil {
		return fail(fmt.Errorf("writing results: %v", v))
	}
	imu.Lock()
	stopped := interrupted
	imu.Unlock()
	summary(u, cfg, st, total, started, stopped)
	if stopped {
		return 130
	}
	return 0
}

func banner(u *ui, cfg *config, pats []pattern, total, already int64) {
	var ps []string
	for _, p := range pats {
		ps = append(ps, p.raw)
	}
	paths := strings.Join(ps, "  ")
	if len(paths) > 80 {
		paths = paths[:77] + "..."
	}
	label := func(s string) string { return "   " + u.paint(sDim, fmt.Sprintf("%-7s", s)) + " " }
	u.println("")
	u.println(" " + u.paint(fg(213), u.sym("◆", "*")) + " " + u.paint(sWhite, "redcheck "+version) +
		u.paint(sDim, "  ·  find sites that redirect to your paths"))
	u.println(u.rule())
	u.println(label("input") + cfg.input + u.paint(sDim, "  ·  ") + u.paint(sBold, commas(total)) + " domains")
	u.println(label("paths") + u.paint(sCyan, paths) + u.paint(sDim, fmt.Sprintf("  (%d)", len(pats))))
	u.println(label("output") + filepath.Join(cfg.outDir, "redpath.txt"))
	if already > 0 {
		u.println(label("resume") + commas(already) + " already done, " + u.paint(sBold, commas(total-already)) + " left")
	}
	u.println(label("speed") + u.paint(sDim, fmt.Sprintf("%d at a time, up to %g/s, %d tries per domain", cfg.concurrency, cfg.rate, cfg.retries+1)))
	u.println(u.rule())
}

// preflight warns about (and where possible fixes) machine limits that would
// make mass checking lose results.
func preflight(u *ui, cfg *config) {
	var rl syscall.Rlimit
	need := uint64(cfg.concurrency)*6 + 256 // two chains per domain, a few sockets each
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) == nil && rl.Cur < need {
		rl.Cur = min(need, rl.Max)
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl)
		syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl)
		if rl.Cur < need {
			c := max(int((rl.Cur-min(rl.Cur, 256))/6), 10)
			u.warn("this machine allows only %d open files, too few for -c %d; using -c %d (fix: sudo bash install-redcheck.sh, then log in again)", rl.Cur, cfg.concurrency, c)
			cfg.concurrency = c
		}
	}
	if mx := readProcInt("/proc/sys/net/netfilter/nf_conntrack_max"); mx > 0 && mx < 262144 {
		u.warn("Linux connection tracking is on with a small table (%d); it will pause when full (fix: sudo bash install-redcheck.sh)", mx)
	}
}

func summary(u *ui, cfg *config, st *stats, total int64, started time.Time, stopped bool) {
	done := st.done.Load()
	red := filepath.Join(cfg.outDir, "redpath.txt")
	state := u.paint(sGreen, "COMPLETE")
	tail := "none skipped"
	switch {
	case stopped:
		state, tail = u.paint(sYellow, "STOPPED"), "run the same command again to continue"
	case done < total:
		state, tail = u.paint(sYellow, "INCOMPLETE"), "run the same command again to continue"
	}
	row := func(sym, style, name string, n int64, extra string) string {
		return "   " + u.paint(style, sym) + " " + fmt.Sprintf("%-12s", name) + u.paint(style, fmt.Sprintf("%12s", commas(n))) + "   " + u.paint(sDim, extra)
	}
	u.println(u.rule())
	u.println("   " + state + u.paint(sDim, "  ·  ") + commas(done) + "/" + commas(total) + " domains in " +
		shortDur(time.Since(started)) + u.paint(sDim, "  ·  ") + tail)
	u.println(row(u.sym("✔", "+"), sGreen, "match", st.get(vMatch), "saved in "+red))
	u.println(row(u.sym("↪", ">"), sCyan, "redirect", st.get(vRedirect), "redirects somewhere else"))
	u.println(row(u.sym("●", "o"), fg(250), "no redirect", st.get(vNoRedirect), "answers without redirecting"))
	u.println(row(u.sym("✖", "x"), sRed, "dead", st.get(vDead), "no answer / domain does not exist"))
	if n := st.get(vUnknown); n > 0 {
		u.println(row("?", sYellow, "unknown", n, "problem on this machine; run again to retry them"))
	}
	u.println(u.rule())
	u.println("   " + u.paint(sDim, "every domain with details: "+filepath.Join(cfg.outDir, "all.tsv")))

	var b strings.Builder
	fmt.Fprintf(&b, "redcheck %s summary (%s)\ninput: %s\n\n", version, time.Now().Format("2006-01-02 15:04:05"), cfg.input)
	fmt.Fprintf(&b, "domains in input: %s\nwith a result:    %s\n", commas(total), commas(done))
	for _, v := range verdictOrder {
		fmt.Fprintf(&b, "  %-11s %s\n", v, commas(st.get(v)))
	}
	switch {
	case done == total:
		fmt.Fprintf(&b, "\nCOMPLETE: all %s domains have a result, none skipped.\n", commas(total))
	default:
		fmt.Fprintf(&b, "\nNOT FINISHED: %s of %s done. Run the same command again to continue.\n", commas(done), commas(total))
	}
	os.WriteFile(filepath.Join(cfg.outDir, "summary.txt"), []byte(b.String()), 0o644)
}
