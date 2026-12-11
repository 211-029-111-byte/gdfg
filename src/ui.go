package main

// The screen. In a terminal: a colourful two-line progress bar that stays in
// place at the bottom, with matches (and warnings) printed above it. When the
// output is not a terminal (a log file, nohup), plain lines are printed.

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

type snapshot struct {
	total, done                                int64
	match, redirect, noredirect, dead, unknown int64
	active, waiting                            int64
	paused                                     bool
	rate                                       float64
	elapsed                                    time.Duration
}

type sample struct {
	t    time.Time
	done int64
}

type ui struct {
	mu       sync.Mutex
	f        *os.File
	live     bool // redraw a progress bar in place
	color    bool
	fancy    bool // Unicode blocks and symbols
	lines    int  // dashboard lines currently on screen
	frame    int
	total    int64
	started  time.Time
	snap     func() snapshot
	every    time.Duration
	quit     chan struct{}
	done     chan struct{}
	running  bool
	samples  []sample
	lastRate float64
}

func newUI(plain, ascii bool, every time.Duration) *ui {
	u := &ui{f: os.Stderr, every: every, quit: make(chan struct{}), done: make(chan struct{})}
	term := os.Getenv("TERM")
	tty := isTerminal(u.f.Fd()) && term != "" && term != "dumb"
	u.live = tty && !plain
	u.color = tty && os.Getenv("NO_COLOR") == ""
	u.fancy = !ascii && utf8Locale()
	return u
}

func utf8Locale() bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := strings.ToLower(os.Getenv(k)); v != "" {
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}

func isTerminal(fd uintptr) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return e == 0
}

func termWidth(fd uintptr) int {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws)))
	if e != 0 || ws.Col == 0 {
		return 100
	}
	return int(ws.Col)
}

// ---------------------------------------------------------------- styling

const (
	sBold   = "1"
	sDim    = "2"
	sRed    = "1;31"
	sGreen  = "1;32"
	sYellow = "1;33"
	sCyan   = "36"
	sWhite  = "1;97"
)

func fg(n int) string { return "38;5;" + itoa(n) }

func (u *ui) paint(style, s string) string {
	if !u.color || s == "" {
		return s
	}
	return "\x1b[" + style + "m" + s + "\x1b[0m"
}

func (u *ui) sym(fancy, plain string) string {
	if u.fancy {
		return fancy
	}
	return plain
}

// visibleLen counts the characters that take up room on screen.
func visibleLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				esc = false
			}
		case r == 0x1b:
			esc = true
		default:
			n++
		}
	}
	return n
}

var (
	spinFancy = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	spinPlain = []string{"|", "/", "-", "\\"}
	gradient  = []int{51, 45, 39, 33, 63, 99, 135, 171, 207, 213}
	partials  = []string{"", "▏", "▎", "▍", "▌", "▋", "▊", "▉"}
)

func (u *ui) bar(frac float64, width int) string {
	frac = max(0, min(1, frac))
	cells := frac * float64(width)
	full := int(cells)
	part := int((cells - float64(full)) * 8)
	var b strings.Builder
	run, runCol := "", -1
	flush := func() {
		if run != "" {
			if runCol < 0 {
				b.WriteString(u.paint(fg(238), run))
			} else {
				b.WriteString(u.paint(fg(runCol), run))
			}
			run = ""
		}
	}
	add := func(col int, s string) {
		if col != runCol {
			flush()
			runCol = col
		}
		run += s
	}
	for i := 0; i < width; i++ {
		col := gradient[i*len(gradient)/width]
		switch {
		case i < full:
			add(col, u.sym("█", "#"))
		case i == full && part > 0 && u.fancy:
			add(col, partials[part])
		default:
			add(-1, u.sym("░", "."))
		}
	}
	flush()
	return b.String()
}

func shortDur(d time.Duration) string {
	if d < 0 {
		return "-"
	}
	d = d.Round(time.Second)
	h, m, s := int(d/time.Hour), int(d%time.Hour/time.Minute), int(d%time.Minute/time.Second)
	switch {
	case h > 99:
		return fmt.Sprintf("%dd%02dh", h/24, h%24)
	case h > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func commas(n int64) string {
	s := fmt.Sprint(n)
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

// ---------------------------------------------------------------- dashboard

func (u *ui) current() snapshot {
	s := u.snap()
	s.total = u.total
	now := time.Now()
	s.elapsed = now.Sub(u.started)
	if n := len(u.samples); n == 0 || now.Sub(u.samples[n-1].t) >= time.Second {
		u.samples = append(u.samples, sample{now, s.done})
		for len(u.samples) > 2 && now.Sub(u.samples[0].t) > 30*time.Second {
			u.samples = u.samples[1:]
		}
	}
	if n := len(u.samples); n >= 2 {
		a, b := u.samples[0], u.samples[n-1]
		if dt := b.t.Sub(a.t).Seconds(); dt > 0 {
			u.lastRate = float64(b.done-a.done) / dt
		}
	}
	s.rate = u.lastRate
	return s
}

func (s snapshot) eta() string {
	if s.done >= s.total {
		return "0s"
	}
	if s.rate < 0.01 {
		return "-"
	}
	return shortDur(time.Duration(float64(s.total-s.done) / s.rate * float64(time.Second)))
}

func (u *ui) render() []string {
	s := u.current()
	w := termWidth(u.f.Fd()) - 1
	frac := 1.0
	if s.total > 0 {
		frac = float64(s.done) / float64(s.total)
	}
	spin := spinPlain[u.frame%len(spinPlain)]
	if u.fancy {
		spin = spinFancy[u.frame%len(spinFancy)]
	}
	if s.done >= s.total {
		spin = u.sym("✔", "*")
	}
	left := " " + u.paint(fg(213), spin) + " " + u.paint(sWhite, "redcheck") + "  "
	right := "  " + u.paint(sYellow, fmt.Sprintf("%5.1f%%", frac*100))
	if count := "  " + u.paint(sDim, commas(s.done)+"/"+commas(s.total)); w-visibleLen(left)-visibleLen(right)-visibleLen(count) >= 20 {
		right += count
	}
	barW := min(50, w-visibleLen(left)-visibleLen(right))
	line1 := left + u.bar(frac, max(barW, 5)) + right

	dot := u.paint(sDim, " · ")
	var segs []string
	if s.paused {
		segs = append(segs, u.paint(sRed, "PAUSED: problem on this machine, see above"))
	}
	segs = append(segs,
		u.paint(sGreen, "match "+commas(s.match)),
		u.paint(sCyan, fmt.Sprintf("%.0f/s", s.rate)),
		u.paint(sDim, "ETA ")+u.paint(sBold, s.eta()),
		u.paint(fg(117), "redirect "+commas(s.redirect)),
		u.paint(fg(250), "no-redirect "+commas(s.noredirect)),
		u.paint(fg(203), "dead "+commas(s.dead)),
		u.paint(sYellow, "retry "+commas(s.waiting)),
		u.paint(sDim, "time ")+shortDur(s.elapsed),
	)
	line2 := "   "
	for i, sg := range segs {
		add := sg
		if i > 0 {
			add = dot + sg
		}
		if visibleLen(line2)+visibleLen(add) > w {
			break
		}
		line2 += add
	}
	return []string{line1, line2}
}

func (u *ui) clear(b *strings.Builder) {
	if u.lines == 0 {
		return
	}
	b.WriteString("\r\x1b[2K")
	for i := 1; i < u.lines; i++ {
		b.WriteString("\x1b[1A\r\x1b[2K")
	}
	u.lines = 0
}

func (u *ui) draw(b *strings.Builder) {
	lines := u.render()
	b.WriteString(strings.Join(lines, "\n"))
	u.lines = len(lines)
}

func (u *ui) redraw() {
	var b strings.Builder
	u.clear(&b)
	u.draw(&b)
	u.f.WriteString(b.String())
}

func (u *ui) start(snap func() snapshot, total int64, started time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.snap, u.total, u.started, u.running = snap, total, started, true
	if u.live {
		u.f.WriteString("\x1b[?25l") // hide the cursor while the bar is drawn
		u.redraw()
		go u.loop()
	} else {
		go u.plainLoop()
	}
}

func (u *ui) loop() {
	defer close(u.done)
	t := time.NewTicker(120 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-u.quit:
			return
		case <-t.C:
			u.mu.Lock()
			u.frame++
			u.redraw()
			u.mu.Unlock()
		}
	}
}

func (u *ui) plainLoop() {
	defer close(u.done)
	t := time.NewTicker(u.every)
	defer t.Stop()
	for {
		select {
		case <-u.quit:
			return
		case <-t.C:
			u.mu.Lock()
			s := u.current()
			pct := 100.0
			if s.total > 0 {
				pct = 100 * float64(s.done) / float64(s.total)
			}
			line := fmt.Sprintf("%s %s/%s (%.2f%%) | match %s | redirect %s | no-redirect %s | dead %s | %.0f/s | ETA %s | retry %s",
				time.Now().Format("15:04:05"), commas(s.done), commas(s.total), pct, commas(s.match), commas(s.redirect),
				commas(s.noredirect), commas(s.dead), s.rate, s.eta(), commas(s.waiting))
			if s.paused {
				line += " | PAUSED"
			}
			u.f.WriteString(line + "\n")
			u.mu.Unlock()
		}
	}
}

// stop leaves the final bar on screen and gives the cursor back.
func (u *ui) stop() {
	u.mu.Lock()
	running := u.running
	u.running = false
	u.mu.Unlock()
	if !running {
		return
	}
	close(u.quit)
	<-u.done
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.live {
		u.redraw()
		u.f.WriteString("\n\x1b[?25h")
		u.lines = 0
	}
}

// restore is for a forced exit: show the cursor again.
func (u *ui) restore() {
	if u.live {
		u.f.WriteString("\x1b[?25h\n")
	}
}

// ---------------------------------------------------------------- messages

// println prints above the bar.
func (u *ui) println(s string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.live && u.lines > 0 {
		var b strings.Builder
		u.clear(&b)
		b.WriteString(s + "\n")
		u.draw(&b)
		u.f.WriteString(b.String())
		return
	}
	u.f.WriteString(s + "\n")
}

func (u *ui) stamp() string {
	return u.paint(sDim, time.Now().Format("15:04:05"))
}

func (u *ui) info(format string, a ...any) {
	u.println(" " + u.stamp() + " " + u.paint(sDim, u.sym("·", "-")) + " " + fmt.Sprintf(format, a...))
}

func (u *ui) warn(format string, a ...any) {
	u.println(" " + u.stamp() + " " + u.paint(sYellow, "! "+fmt.Sprintf(format, a...)))
}

func (u *ui) errorf(format string, a ...any) {
	u.println(" " + u.stamp() + " " + u.paint(sRed, "ERROR: "+fmt.Sprintf(format, a...)))
}

func (u *ui) match(r *result) {
	if !u.live && !u.color {
		u.println(fmt.Sprintf("MATCH %s -> %s (%s, %s)", r.domain, r.matchURL, r.via, r.pattern))
		return
	}
	u.println(" " + u.paint(sGreen, u.sym("✔", "+")+" MATCH") + "  " + u.paint(sWhite, r.domain) + "  " +
		u.paint(sDim, u.sym("→", "->")) + "  " + u.paint(sCyan, r.matchURL) + "  " +
		u.paint(sYellow, r.via) + u.paint(sDim, " · "+r.pattern))
}

func (u *ui) rule() string {
	w := min(termWidth(u.f.Fd())-2, 72)
	return " " + u.paint(fg(99), strings.Repeat(u.sym("─", "-"), max(w, 20)))
}
