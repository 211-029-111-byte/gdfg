package main

// Reading the input list, cleaning up each line into a host name,
// and the results files (including resume after a crash or Ctrl+C).

import (
	"bufio"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxLineKeep = 2048

// readLines calls fn for every line of the file with its 1-based line number.
// "\n" and "\r\n" endings are removed. Absurdly long lines are cut (they can't
// be valid domains anyway) but still count as one line.
func readLines(path string, fn func(n int64, line string) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	var n int64
	buf := make([]byte, 0, 256)
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) > 0 {
					n++
					return fn(n, string(buf))
				}
				return nil
			}
			return err
		}
		if len(buf) < maxLineKeep {
			if room := maxLineKeep - len(buf); len(chunk) > room {
				chunk = chunk[:room]
			}
			buf = append(buf, chunk...)
		}
		if isPrefix {
			continue
		}
		n++
		if err := fn(n, string(buf)); err != nil {
			return err
		}
		buf = buf[:0]
	}
}

// isJobLine reports whether a line holds something to check
// (blank lines and lines starting with # are ignored).
func isJobLine(line string) bool {
	t := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	return t != "" && !strings.HasPrefix(t, "#")
}

var dotReplacer = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// normalize turns one input line into a lowercase ASCII host name. It accepts
// plain domains, URLs (scheme, path and port are dropped), Unicode (IDN)
// domains and IPv4 addresses. bad is non-empty when the line is unusable.
func normalize(line string) (host string, ip netip.Addr, bad string) {
	s := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	s = dotReplacer.Replace(s)
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*.")
	s = strings.ToLower(s)
	if s == "" {
		return "", ip, "invalid_domain"
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Is4() {
			return s, a, ""
		}
		return "", ip, "invalid_domain"
	}
	if !isASCII(s) {
		if !utf8.ValidString(s) {
			return "", ip, "invalid_domain"
		}
		a, ok := toASCII(s)
		if !ok {
			return "", ip, "invalid_domain"
		}
		s = a
	}
	if !validHost(s) {
		return "", ip, "invalid_domain"
	}
	return s, ip, ""
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func validHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labelLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.':
			if labelLen == 0 {
				return false
			}
			labelLen = 0
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			labelLen++
			if labelLen > 63 {
				return false
			}
		default:
			return false
		}
	}
	return labelLen > 0
}

// sanitize makes an unusable input line safe to store in the TSV file.
func sanitize(line string) string {
	s := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return '?'
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	if s == "" {
		s = "?"
	}
	return s
}

func hashName(s string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(s))
	v := h.Sum32()
	if v == 0 {
		v = 1
	}
	return v
}

// jobName is what gets stored in the domain column for an input line.
func jobName(line string) (name string, ip netip.Addr, bad string) {
	host, ip, bad := normalize(line)
	if bad != "" {
		return sanitize(line), ip, bad
	}
	return host, ip, ""
}

// ---------------------------------------------------------------- results

const resultsHeader = "# line\tdomain\tverdict\thttp_code\turl\tip\treason\tattempts\tchecked_at_utc\n"

type savedResult struct {
	line    int64
	domain  string
	verdict string
	reason  string
}

func parseResultLine(s string) (savedResult, bool) {
	s = strings.TrimSuffix(s, "\n")
	if strings.HasPrefix(s, "#") {
		return savedResult{}, false
	}
	f := strings.Split(s, "\t")
	if len(f) != 9 {
		return savedResult{}, false
	}
	n, err := strconv.ParseInt(f[0], 10, 64)
	if err != nil || n <= 0 {
		return savedResult{}, false
	}
	switch f[2] {
	case "ALIVE", "DEAD", "UNKNOWN":
	default:
		return savedResult{}, false
	}
	return savedResult{line: n, domain: f[1], verdict: f[2], reason: f[6]}, true
}

// resumeState is what an earlier (interrupted) run already finished.
type resumeState struct {
	done      []uint32 // done[line] = hash of the domain on that line; 0 = not done
	count     int64
	alive     int64
	dead      int64
	unknown   int64
	reasons   map[string]int64
	truncated int64 // bytes of a half-written last line that were removed
	badLines  int
}

// loadResults reads results.tsv from an earlier run. A half-written last line
// (power loss, kill -9) is cut off so that domain simply gets checked again.
func loadResults(path string) (*resumeState, error) {
	st := &resumeState{reasons: map[string]int64{}}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	var off, good int64
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		off += int64(len(line))
		good = off
		r, ok := parseResultLine(line)
		if !ok {
			if !strings.HasPrefix(line, "#") {
				st.badLines++
			}
			continue
		}
		if r.line >= int64(len(st.done)) {
			newLen := max(r.line+1, int64(2*len(st.done)))
			st.done = append(st.done, make([]uint32, newLen-int64(len(st.done)))...)
		}
		if st.done[r.line] != 0 {
			st.badLines++ // duplicate; keep the first
			continue
		}
		st.done[r.line] = hashName(r.domain)
		st.count++
		switch r.verdict {
		case "ALIVE":
			st.alive++
		case "DEAD":
			st.dead++
			st.reasons[category(r.reason)]++
		case "UNKNOWN":
			st.unknown++
		}
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > good {
		st.truncated = fi.Size() - good
		if err := f.Truncate(good); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// rebuildLists rewrites alive.txt, dead.txt and unknown.txt from results.tsv
// so they always agree with it (results.tsv is the source of truth).
func rebuildLists(dir string) error {
	names := []string{"alive.txt", "dead.txt", "unknown.txt"}
	ws := make([]*bufio.Writer, 3)
	fs := make([]*os.File, 3)
	for i, n := range names {
		f, err := os.Create(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		fs[i] = f
		ws[i] = bufio.NewWriterSize(f, 1<<20)
	}
	seen := map[int64]bool{}
	f, err := os.Open(filepath.Join(dir, "results.tsv"))
	if err == nil {
		br := bufio.NewReaderSize(f, 1<<20)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				break
			}
			r, ok := parseResultLine(line)
			if !ok || seen[r.line] {
				continue
			}
			seen[r.line] = true
			switch r.verdict {
			case "ALIVE":
				ws[0].WriteString(r.domain + "\n")
			case "DEAD":
				ws[1].WriteString(r.domain + "\t" + r.reason + "\n")
			case "UNKNOWN":
				ws[2].WriteString(r.domain + "\t" + r.reason + "\n")
			}
		}
		f.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for i := range ws {
		if err := ws[i].Flush(); err != nil {
			return err
		}
		if err := fs[i].Close(); err != nil {
			return err
		}
	}
	return nil
}

// scanInput counts the lines to check and verifies that lines finished in an
// earlier run still hold the same domain (so a changed input file can't
// silently mix up results).
func scanInput(path string, done []uint32) (total, already int64, err error) {
	err = readLines(path, func(n int64, line string) error {
		if !isJobLine(line) {
			return nil
		}
		total++
		if n < int64(len(done)) && done[n] != 0 {
			name, _, _ := jobName(line)
			if done[n] != hashName(name) {
				return fmt.Errorf("line %d of the input (%q) is not the domain saved for that line in results.tsv: "+
					"the input file changed since the last run. Use a new -o folder, or delete the old results folder", n, name)
			}
			already++
		}
		return nil
	})
	return
}

// outFiles are the result files, appended to while the run goes on.
type outFiles struct {
	files                 []*os.File
	res, alive, dead, unk *bufio.Writer
}

func openOutputs(dir string) (*outFiles, error) {
	o := &outFiles{}
	open := func(name string) (*bufio.Writer, *os.File, error) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, nil, err
		}
		o.files = append(o.files, f)
		return bufio.NewWriterSize(f, 256<<10), f, nil
	}
	var rf *os.File
	var err error
	if o.res, rf, err = open("results.tsv"); err != nil {
		return nil, err
	}
	if fi, err := rf.Stat(); err == nil && fi.Size() == 0 {
		o.res.WriteString(resultsHeader)
	}
	if o.alive, _, err = open("alive.txt"); err != nil {
		return nil, err
	}
	if o.dead, _, err = open("dead.txt"); err != nil {
		return nil, err
	}
	if o.unk, _, err = open("unknown.txt"); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *outFiles) write(r *result) error {
	_, err := fmt.Fprintf(o.res, "%d\t%s\t%s\t%d\t%s\t%s\t%s\t%d\t%s\n",
		r.line, r.domain, r.verdict, r.code, dash(r.url), dash(r.ip), dash(r.reason), r.attempts,
		r.at.UTC().Format("2006-01-02T15:04:05Z"))
	if err != nil {
		return err
	}
	switch r.verdict {
	case vAlive:
		_, err = o.alive.WriteString(r.domain + "\n")
	case vDead:
		_, err = o.dead.WriteString(r.domain + "\t" + dash(r.reason) + "\n")
	case vUnknown:
		_, err = o.unk.WriteString(r.domain + "\t" + dash(r.reason) + "\n")
	}
	return err
}

// flush writes results.tsv first, so the derived lists never get ahead of it.
func (o *outFiles) flush() error {
	for _, w := range []*bufio.Writer{o.res, o.alive, o.dead, o.unk} {
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func (o *outFiles) close() error {
	err := o.flush()
	for _, f := range o.files {
		f.Sync()
		if e := f.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
