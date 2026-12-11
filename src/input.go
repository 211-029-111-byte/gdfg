package main

// Reading the input list, cleaning up each line into a host name,
// and the results files (including resume after a crash or Ctrl+C).

import (
	"bufio"
	"errors"
	"hash/fnv"
	"io"
	"net/netip"
	"os"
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
