package main

// Result files. all.tsv has one line per domain and is the source of truth
// (resume reads it); redpath.txt is the list of matching redirect URLs.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const allHeader = "# line\tdomain\tverdict\tmatched_url\tpattern\tvia\tfirst_redirect\tfinal_url\tfinal_code\tnote\tattempts\tchecked_at_utc\n"

const allFields = 12

type savedResult struct {
	line     int64
	domain   string
	verdict  string
	matchURL string
}

func parseResultLine(s string) (savedResult, bool) {
	s = strings.TrimSuffix(s, "\n")
	if strings.HasPrefix(s, "#") {
		return savedResult{}, false
	}
	f := strings.Split(s, "\t")
	if len(f) != allFields {
		return savedResult{}, false
	}
	n, err := strconv.ParseInt(f[0], 10, 64)
	if err != nil || n <= 0 {
		return savedResult{}, false
	}
	switch verdict(f[2]) {
	case vMatch, vRedirect, vNoRedirect, vDead, vUnknown:
	default:
		return savedResult{}, false
	}
	return savedResult{line: n, domain: f[1], verdict: f[2], matchURL: f[3]}, true
}

// resumeState is what an earlier (interrupted) run already finished.
type resumeState struct {
	done      []uint32 // done[line] = hash of the domain on that line; 0 = not done
	counts    map[verdict]int64
	truncated int64
	badLines  int
}

// loadResults reads all.tsv from an earlier run. A half-written last line
// (power loss, kill -9) is cut off so that domain is simply checked again.
func loadResults(path string) (*resumeState, error) {
	st := &resumeState{counts: map[verdict]int64{}}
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
			st.badLines++
			continue
		}
		st.done[r.line] = hashName(r.domain)
		st.counts[verdict(r.verdict)]++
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

// rebuildMatches rewrites redpath.txt from all.tsv so the two always agree.
func rebuildMatches(dir string) error {
	out, err := os.Create(filepath.Join(dir, "redpath.txt"))
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(out, 1<<20)
	seen := map[int64]bool{}
	if f, err := os.Open(filepath.Join(dir, "all.tsv")); err == nil {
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
			if verdict(r.verdict) == vMatch {
				w.WriteString(r.matchURL + "\n")
			}
		}
		f.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		out.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// scanInput counts the lines to check and makes sure lines finished in an
// earlier run still hold the same domain.
func scanInput(path string, done []uint32) (total, already int64, err error) {
	err = readLines(path, func(n int64, line string) error {
		if !isJobLine(line) {
			return nil
		}
		total++
		if n < int64(len(done)) && done[n] != 0 {
			name, _, _ := jobName(line)
			if done[n] != hashName(name) {
				return fmt.Errorf("line %d of the input (%q) is not the domain saved for that line in all.tsv: "+
					"the input file changed since the last run. Use a new -o folder, or delete the old one", n, name)
			}
			already++
		}
		return nil
	})
	return
}

type outFiles struct {
	files []*os.File
	all   *bufio.Writer
	red   *bufio.Writer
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
	var af *os.File
	var err error
	if o.all, af, err = open("all.tsv"); err != nil {
		return nil, err
	}
	if fi, err := af.Stat(); err == nil && fi.Size() == 0 {
		o.all.WriteString(allHeader)
	}
	if o.red, _, err = open("redpath.txt"); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *outFiles) write(r *result) error {
	_, err := fmt.Fprintf(o.all, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%d\t%s\n",
		r.line, cell(r.domain), r.verdict, cell(r.matchURL), cell(r.pattern), cell(r.via), cell(r.firstRedirect),
		cell(r.finalURL), r.finalCode, cell(r.note), r.attempts, r.at.UTC().Format("2006-01-02T15:04:05Z"))
	if err != nil {
		return err
	}
	if r.verdict == vMatch {
		_, err = o.red.WriteString(cell(r.matchURL) + "\n")
	}
	return err
}

// flush writes all.tsv first, so redpath.txt never gets ahead of it.
func (o *outFiles) flush() error {
	if err := o.all.Flush(); err != nil {
		return err
	}
	return o.red.Flush()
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

// cell makes a value safe for one TSV column.
func cell(s string) string {
	if s == "" {
		return "-"
	}
	if strings.ContainsAny(s, "\t\r\n") {
		s = strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(s)
	}
	if len(s) > 4096 {
		s = s[:4096]
	}
	return s
}
