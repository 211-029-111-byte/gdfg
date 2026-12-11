package main

import (
	"net/url"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestPatterns(t *testing.T) {
	cases := []struct {
		pat string
		yes []string
		no  []string
	}{
		{"/home/index.php",
			[]string{"https://a.com/home/index.php", "http://a.com/HOME/Index.PHP", "https://a.com/home/index.php?x=1", "https://a.com/home/index.php/extra"},
			[]string{"https://a.com/home/index.php5", "https://a.com/home/", "https://a.com/x/home/index.php", "https://a.com/"}},
		{"/wordpress",
			[]string{"https://a.com/wordpress", "https://a.com/wordpress/", "https://a.com/wordpress/wp-admin/"},
			[]string{"https://a.com/wordpress2/", "https://a.com/word", "https://a.com/blog/wordpress"}},
		{"/wordpress/", []string{"https://a.com/wordpress"}, []string{"https://a.com/wordpressx"}},
		{"/*/index.php", []string{"https://a.com/home/index.php", "https://a.com/a/b/index.php"}, []string{"https://a.com/index.php"}},
		{"index.php", []string{"https://a.com/home/index.php", "https://a.com/index.php"}, []string{"https://a.com/home/"}},
		{"wp-*", []string{"https://a.com/blog/wp-login.php"}, []string{"https://a.com/blog/"}},
		{"/", []string{"https://a.com/", "https://a.com"}, []string{"https://a.com/x"}},
		{"https://Example.com/new", []string{"https://example.com/new/x", "https://example.com:443/new"}, []string{"http://example.com/new", "https://example.com/old"}},
		{"/index.php?page=home", []string{"https://a.com/index.php?page=home&x=1"}, []string{"https://a.com/index.php", "https://a.com/index.php?page=about"}},
	}
	for _, c := range cases {
		p := newPattern(c.pat)
		for _, s := range c.yes {
			if !p.match(mustURL(t, s)) {
				t.Errorf("%q should match %s", c.pat, s)
			}
		}
		for _, s := range c.no {
			if p.match(mustURL(t, s)) {
				t.Errorf("%q should NOT match %s", c.pat, s)
			}
		}
	}
}

func TestLoadPatterns(t *testing.T) {
	ps, err := loadPatterns("/home/index.php, /wordpress ,/home/index.php")
	if err != nil || len(ps) != 2 {
		t.Fatalf("comma list: %v %v", ps, err)
	}
	if _, err := loadPatterns("missing-file.txt"); err == nil {
		t.Error("a missing .txt file must be an error, not a pattern")
	}
}

func TestHTMLRedirects(t *testing.T) {
	cases := []struct{ html, want, via string }{
		{`<meta http-equiv="refresh" content="0; url=/home/index.php">`, "/home/index.php", "meta-refresh"},
		{`<META HTTP-EQUIV="Refresh" CONTENT="5;URL='https://x.com/a'">`, "https://x.com/a", "meta-refresh"},
		{`<meta content="0;url=/x" http-equiv="refresh">`, "/x", "meta-refresh"},
		{`<meta http-equiv=refresh content=0;url=/y>`, "/y", "meta-refresh"},
		{`<meta http-equiv="refresh" content="0;url=/a?b=1&amp;c=2">`, "/a?b=1&c=2", "meta-refresh"},
		{`<meta http-equiv="refresh" content="30">`, "", ""},
		{`<script>window.location.href = "/home/index.php";</script>`, "/home/index.php", "javascript"},
		{`<script>location.replace('https://x.com/new')</script>`, "https://x.com/new", "javascript"},
		{`<script>top.location="\/home\/index.php"</script>`, "/home/index.php", "javascript"},
		{`<script>if (location.href == "x") {}</script>`, "", ""},
		{`<script>location.href = "#";</script>`, "", ""},
		{`<script>location.href = base + "/x";</script>`, "", ""},
		{`<p>no redirect here</p>`, "", ""},
	}
	for _, c := range cases {
		got, via := findHTMLRedirect([]byte(c.html))
		if got != c.want || via != c.via {
			t.Errorf("%s\n  got %q,%q want %q,%q", c.html, got, via, c.want, c.via)
		}
	}
}

func TestResolveRef(t *testing.T) {
	base := mustURL(t, "https://x.com/a/b")
	for ref, want := range map[string]string{
		"home/index.php":     "https://x.com/a/home/index.php",
		"/home":              "https://x.com/home",
		"//cdn.x.com/p":      "https://cdn.x.com/p",
		"http://y.com":       "http://y.com/",
		"https://x.com/a b":  "https://x.com/a%20b",
		"HTTPS://X.COM:443/": "https://x.com/",
		"/p#frag":            "https://x.com/p",
	} {
		u, ok := resolveRef(base, ref)
		if !ok {
			t.Errorf("%q: not resolved", ref)
			continue
		}
		if u.Scheme == "http" || u.Scheme == "https" {
			normalizeURLHost(u)
		}
		if got := cleanURL(u); got != want {
			t.Errorf("%q -> %q want %q", ref, got, want)
		}
	}
	if _, ok := resolveRef(base, "   "); ok {
		t.Error("empty location must fail")
	}
}

func TestCombine(t *testing.T) {
	done := chainResult{state: chDone, trusted: true, finalURL: "https://a.com/", finalCode: 200}
	joinedRedirect := chainResult{state: chJoined, trusted: true, redirected: true, firstRedirect: "https://a.com/"}
	if hr := combine(done, joinedRedirect); hr.kind != hrFound || hr.verdict != vRedirect || hr.c.firstRedirect != "https://a.com/" {
		t.Errorf("http->https then 200: %+v", hr)
	}
	untrustedMatch := chainResult{state: chMatch, trusted: false, matchURL: "https://a.com/home/index.php", redirected: true}
	if hr := combine(untrustedMatch, done); hr.verdict != vNoRedirect || hr.note == "" {
		t.Errorf("wrong-certificate https must not beat the real http site: %+v", hr)
	}
	noResp := chainResult{state: chNoResp, reason: "connect_refused"}
	if hr := combine(untrustedMatch, noResp); hr.verdict != vMatch || hr.note == "" {
		t.Errorf("only answer was https with another certificate: %+v", hr)
	}
	broken := chainResult{state: chBroken, trusted: true, redirected: true, reason: "hop 1: connect_timeout"}
	if hr := combine(done, broken); hr.kind != hrRetry {
		t.Errorf("a broken chain must be retried: %+v", hr)
	}
	trustedMatch := chainResult{state: chMatch, trusted: true, matchURL: "http://a.com/home/index.php"}
	if hr := combine(broken, trustedMatch); hr.verdict != vMatch {
		t.Errorf("a match wins over a broken chain: %+v", hr)
	}
	if hr := combine(noResp, noResp); hr.kind != hrNoResp {
		t.Errorf("no answers: %+v", hr)
	}
}

func TestNormalizeAndPunycode(t *testing.T) {
	u := mustURL(t, "http://MÜNCHEN.de./x")
	if !normalizeURLHost(u) || u.Host != "xn--mnchen-3ya.de" {
		t.Errorf("got %q", u.Host)
	}
}
