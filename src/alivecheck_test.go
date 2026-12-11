package main

import (
	"net/netip"
	"testing"

	"alivecheck/internal/dnsmessage"
)

func TestNormalize(t *testing.T) {
	cases := []struct{ in, host, bad string }{
		{"example.com", "example.com", ""},
		{"  Example.COM.  ", "example.com", ""},
		{"https://www.example.com/path?x=1#y", "www.example.com", ""},
		{"http://user:pw@example.com:8080/", "example.com", ""},
		{"example.com\r", "example.com", ""},
		{"*.example.com", "example.com", ""},
		{"example.com some other text", "example.com", ""},
		{"münchen.de", "xn--mnchen-3ya.de", ""},
		{"例え.jp", "xn--r8jz45g.jp", ""},
		{"bücher。de", "xn--bcher-kva.de", ""},
		{"93.184.216.34", "93.184.216.34", ""},
		{"bad domain!.com", "bad", ""}, // first field only
		{"bad!.com", "", "invalid_domain"},
		{"a..b", "", "invalid_domain"},
		{"x....", "", "invalid_domain"},
	}
	for _, c := range cases {
		host, _, bad := normalize(c.in)
		if host != c.host || bad != c.bad {
			t.Errorf("normalize(%q) = %q,%q want %q,%q", c.in, host, bad, c.host, c.bad)
		}
	}
	long := ""
	for i := 0; i < 64; i++ {
		long += "a"
	}
	if _, _, bad := normalize(long + ".com"); bad == "" {
		t.Error("64-char label should be invalid")
	}
}

// Vectors checked against Python's built-in punycode codec, incl. RFC 3492 samples.
func TestPunycode(t *testing.T) {
	for in, want := range map[string]string{
		"münchen":                "mnchen-3ya",
		"bücher":                 "bcher-kva",
		"ليهمابتكلموشعربي؟":      "egbpdaj6bu4bxfgehfvwxn",
		"他们为什么不说中文":              "ihqwcrb4cv8a8dqg056pqjye",
		"пример":                 "e1afmkfd",
		"Pročprostěnemluvíčesky": "Proprostnemluvesky-uyb24dma41a",
		"3年B組金八先生":               "3B-ww4c5e180e575a65lsy2b",
		"mañana":                 "maana-pta",
	} {
		got, ok := punycodeEncode(in)
		if !ok || got != want {
			t.Errorf("punycode(%q) = %q want %q", in, got, want)
		}
	}
}

func TestStatusFromHead(t *testing.T) {
	for in, want := range map[string]int{
		"HTTP/1.1 200 OK\r\n":     200,
		"HTTP/1.0 503 Service ":   503,
		"HTTP/2 404 \r\n\r\n   ":  404,
		"SSH-2.0-OpenSSH_8.9\r\n": 0,
		"HTTP/1.1 2":              0,
	} {
		if got := statusFromHead([]byte(in)); got != want {
			t.Errorf("statusFromHead(%q) = %d want %d", in, got, want)
		}
	}
}

func TestPickIPs(t *testing.T) {
	var ips []netip.Addr
	for i := 1; i <= 5; i++ {
		ips = append(ips, netip.AddrFrom4([4]byte{1, 1, 1, byte(i)}))
	}
	seen := map[netip.Addr]bool{}
	for a := 0; a < 4; a++ {
		got := pickIPs(ips, a, 2)
		if len(got) != 2 || got[0] != ips[0] {
			t.Fatalf("attempt %d: %v (first DNS answer must always be tried)", a, got)
		}
		seen[got[1]] = true
	}
	if len(seen) != 4 {
		t.Errorf("backup IPs should rotate over all others, got %v", seen)
	}
	if got := pickIPs(ips[:2], 3, 2); len(got) != 2 {
		t.Errorf("small lists are tried whole: %v", got)
	}
}

func buildReply(t *testing.T, rcode dnsmessage.RCode, ra bool, ips ...string) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true, RecursionAvailable: ra, RCode: rcode})
	b.StartQuestions()
	name := dnsmessage.MustNewName("example.com.")
	b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for _, s := range ips {
		b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: netip.MustParseAddr(s).As4()})
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestParseAnswer(t *testing.T) {
	if r := parseAnswer(buildReply(t, dnsmessage.RCodeSuccess, true, "1.2.3.4", "1.2.3.4", "5.6.7.8")); r.kind != dnsOK || len(r.ips) != 2 {
		t.Errorf("A records: %+v", r)
	}
	if r := parseAnswer(buildReply(t, dnsmessage.RCodeNameError, true)); r.kind != dnsNXDomain {
		t.Errorf("NXDOMAIN: %+v", r)
	}
	if r := parseAnswer(buildReply(t, dnsmessage.RCodeSuccess, true)); r.kind != dnsNoData {
		t.Errorf("NODATA: %+v", r)
	}
	if r := parseAnswer(buildReply(t, dnsmessage.RCodeServerFailure, true)); r.kind != dnsFail || r.reason != "dns_servfail" {
		t.Errorf("SERVFAIL: %+v", r)
	}
	// a server that is not a recursive resolver must not be believed
	if r := parseAnswer(buildReply(t, dnsmessage.RCodeNameError, false)); r.kind != dnsFail {
		t.Errorf("non-recursive NXDOMAIN: %+v", r)
	}
}

func TestPublicIPv4(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "93.184.216.34": true, "127.0.0.1": false, "10.1.2.3": false,
		"192.168.1.1": false, "169.254.169.254": false, "0.0.0.0": false, "100.64.1.1": false,
		"172.16.5.5": false, "224.0.0.1": false, "255.255.255.255": false, "192.0.2.1": false,
	} {
		if got := publicIPv4(netip.MustParseAddr(s)); got != want {
			t.Errorf("publicIPv4(%s) = %v", s, got)
		}
	}
}

func TestCategory(t *testing.T) {
	for in, want := range map[string]string{
		"dns_nxdomain": "domain does not exist (NXDOMAIN)",
		"https=connect_timeout,http=connect_timeout": "server not answering (connect timeout)",
		"https=connect_refused,http=connect_refused": "connection refused (no web server)",
		"https=tls_timeout,http=read_timeout":        "connects but never sends an HTTP reply",
	} {
		if got := category(in); got != want {
			t.Errorf("category(%q) = %q", in, got)
		}
	}
}
