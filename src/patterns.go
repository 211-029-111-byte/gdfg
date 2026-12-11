package main

// What counts as "redirects there": matching a redirect target against the
// paths in urls.txt, and finding redirects written inside HTML pages.

import (
	"bytes"
	"fmt"
	"html"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const (
	patPath     = iota // "/home/index.php": that path, or anything below it if it is a folder
	patGlob            // "/*/index.php": * is a wildcard
	patContains        // "index.php": anywhere in the path
	patURL             // "https://site.com/x": the redirect URL starts with this
)

type pattern struct {
	raw   string
	kind  int
	val   string
	re    *regexp.Regexp
	query bool // the pattern has a "?": compare against path + query string
}

// loadPatterns reads a file with one pattern per line, or a comma list.
func loadPatterns(src string) ([]pattern, error) {
	var items []string
	low := strings.ToLower(src)
	if b, err := os.ReadFile(src); err == nil {
		items = strings.Split(string(b), "\n")
	} else if !strings.HasPrefix(src, "/") && (strings.HasSuffix(low, ".txt") || strings.HasSuffix(low, ".lst")) {
		return nil, fmt.Errorf("cannot read the paths file %q: %v", src, err)
	} else {
		items = strings.Split(src, ",") // given directly, e.g. -p /home/index.php,/wordpress
	}
	var out []pattern
	seen := map[string]bool{}
	for _, s := range items {
		s = strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
		if s == "" || strings.HasPrefix(s, "#") || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, newPattern(s))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no paths to look for in %q (put one per line, e.g. /home/index.php)", src)
	}
	return out, nil
}

func newPattern(s string) pattern {
	s = strings.NewReplacer("\t", "", "\r", "").Replace(s)
	low := strings.ToLower(s)
	p := pattern{raw: s, val: low, query: strings.Contains(s, "?")}
	switch {
	case strings.Contains(low, "://"):
		p.kind = patURL
	case strings.Contains(low, "*"):
		p.kind = patGlob
		expr := strings.ReplaceAll(regexp.QuoteMeta(low), `\*`, `.*`)
		if !strings.HasPrefix(low, "/") && !strings.HasPrefix(low, "*") {
			expr = ".*" + expr
		}
		p.re = regexp.MustCompile("^" + expr + "$")
	case strings.HasPrefix(low, "/"):
		p.kind = patPath
		if low != "/" {
			p.val = strings.TrimSuffix(low, "/")
		}
	default:
		p.kind = patContains
	}
	return p
}

func (p pattern) match(u *url.URL) bool {
	path := strings.ToLower(u.Path)
	if path == "" {
		path = "/"
	}
	subject := path
	if p.query && u.RawQuery != "" {
		subject += "?" + strings.ToLower(u.RawQuery)
	}
	switch p.kind {
	case patURL:
		return strings.HasPrefix(strings.ToLower(cleanURL(u)), p.val)
	case patGlob:
		return p.re.MatchString(subject)
	case patContains:
		return strings.Contains(subject, p.val)
	}
	if p.val == "/" {
		return path == "/"
	}
	if p.query {
		return strings.HasPrefix(subject, p.val)
	}
	return subject == p.val || strings.HasPrefix(subject, p.val+"/")
}

// ---------------------------------------------------------------- URLs

// cleanURL writes u without the fragment and without default ports.
func cleanURL(u *url.URL) string {
	c := *u
	c.Fragment, c.RawFragment = "", ""
	c.Scheme = strings.ToLower(c.Scheme)
	host := strings.ToLower(c.Hostname())
	if p := c.Port(); p != "" && !(c.Scheme == "http" && p == "80") && !(c.Scheme == "https" && p == "443") {
		host += ":" + p
	}
	c.Host = host
	if c.Path == "" && c.RawPath == "" && c.Opaque == "" {
		c.Path = "/"
	}
	return c.String()
}

// resolveRef turns a Location value (absolute, relative, //host/...) into an
// absolute URL. Browsers accept a few things Go's parser rejects; tidy those.
func resolveRef(base *url.URL, ref string) (*url.URL, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, false
	}
	r, err := url.Parse(ref)
	if err != nil {
		r, err = url.Parse(strings.NewReplacer(" ", "%20", "\\", "/", "|", "%7C", "^", "%5E", "\"", "%22").Replace(ref))
		if err != nil {
			return nil, false
		}
	}
	u := base.ResolveReference(r)
	u.Fragment, u.RawFragment = "", ""
	if u.Host == "" && (u.Scheme == "http" || u.Scheme == "https") {
		return nil, false
	}
	return u, true
}

// ---------------------------------------------------------------- HTML redirects

var (
	metaTagRe  = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	refreshRe  = regexp.MustCompile(`(?is)http-equiv\s*=\s*["']?\s*refresh`)
	contentRe  = regexp.MustCompile(`(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	jsAssignRe = regexp.MustCompile(`(?is)(?:\b(?:window|document|top|self|parent)\s*\.\s*)?\blocation(?:\s*\.\s*href)?\s*=\s*["']([^"'\s]+)["']`)
	jsCallRe   = regexp.MustCompile(`(?is)\blocation\s*\.\s*(?:replace|assign)\s*\(\s*["']([^"'\s]+)["']\s*\)`)
)

// findHTMLRedirect looks for <meta http-equiv="refresh" content="0;url=...">
// and for simple JavaScript redirects (location.href = "...").
func findHTMLRedirect(body []byte) (target, via string) {
	low := bytes.ToLower(body)
	if bytes.Contains(low, []byte("refresh")) {
		for _, tag := range metaTagRe.FindAll(body, 50) {
			if !refreshRe.Match(tag) {
				continue
			}
			m := contentRe.FindSubmatch(tag)
			if m == nil {
				continue
			}
			c := string(m[1]) + string(m[2]) + string(m[3])
			if t := refreshTarget(html.UnescapeString(c)); t != "" {
				return t, "meta-refresh"
			}
		}
	}
	if bytes.Contains(low, []byte("location")) {
		for _, re := range []*regexp.Regexp{jsAssignRe, jsCallRe} {
			for _, m := range re.FindAllSubmatch(body, 20) {
				t := strings.ReplaceAll(html.UnescapeString(string(m[1])), `\/`, `/`)
				lt := strings.ToLower(t)
				if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(lt, "javascript:") || strings.Contains(t, "+") {
					continue
				}
				return t, "javascript"
			}
		}
	}
	return "", ""
}

// refreshTarget reads the URL out of a refresh value like "0; URL='/x'".
// A refresh without a URL just reloads the page and is not a redirect.
func refreshTarget(c string) string {
	c = strings.TrimSpace(c)
	i := 0
	for i < len(c) && (c[i] >= '0' && c[i] <= '9' || c[i] == '.') {
		i++
	}
	rest := strings.TrimLeft(strings.TrimSpace(c[i:]), ";, ")
	if len(rest) >= 3 && strings.EqualFold(rest[:3], "url") {
		r := strings.TrimSpace(rest[3:])
		if strings.HasPrefix(r, "=") {
			rest = strings.TrimSpace(r[1:])
		}
	}
	return strings.Trim(rest, `'" `)
}
