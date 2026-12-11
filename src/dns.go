package main

// A small DNS client. Unlike the system resolver it tells apart
// "domain does not exist" (NXDOMAIN), "exists but has no IPv4 address"
// (NODATA) and "the lookup itself failed" (timeout / SERVFAIL), which matters
// for accuracy: only the first two are real answers. A "does not exist"
// answer is always double-checked with a second resolver.

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"alivecheck/internal/dnsmessage"
)

type dnsKind int

const (
	dnsOK       dnsKind = iota // got IPv4 addresses
	dnsNXDomain                // the domain does not exist
	dnsNoData                  // the domain exists but has no IPv4 address
	dnsFail                    // lookup failed (timeout, SERVFAIL, ...): retry later
	dnsLocal                   // problem on this machine (no sockets, ...)
)

type dnsResult struct {
	kind   dnsKind
	ips    []netip.Addr
	reason string
	msg    string
}

type resolver struct {
	servers []string // "ip:port"
}

// lookup resolves the A records of name. start picks the first resolver so
// load is spread and retries use a different one.
func (r *resolver) lookup(ctx context.Context, name string, start int, timeout time.Duration) dnsResult {
	n := len(r.servers)
	if start < 0 {
		start = -start
	}
	tries := max(min(n, 3), 2)
	last := dnsResult{kind: dnsFail, reason: "dns_error"}
	for t := 0; t < tries; t++ {
		idx := (start + t) % n
		res := r.query(ctx, r.servers[idx], name, timeout)
		switch res.kind {
		case dnsOK, dnsLocal:
			return res
		case dnsNXDomain, dnsNoData:
			return r.confirm(ctx, name, idx, res, timeout)
		}
		last = res
		if ctx.Err() != nil {
			break
		}
	}
	return last
}

// confirm asks other resolvers before believing a "no address" answer.
func (r *resolver) confirm(ctx context.Context, name string, firstIdx int, first dnsResult, timeout time.Duration) dnsResult {
	n := len(r.servers)
	tries := max(min(n-1, 2), 1)
	for t := 1; t <= tries; t++ {
		idx := (firstIdx + t) % n
		res := r.query(ctx, r.servers[idx], name, timeout)
		switch res.kind {
		case dnsOK, dnsLocal:
			return res
		case dnsNXDomain, dnsNoData:
			if res.kind == dnsNoData || first.kind == dnsNoData {
				res.kind = dnsNoData
			}
			return res
		}
		if ctx.Err() != nil {
			break
		}
	}
	return dnsResult{kind: dnsFail, reason: "dns_unconfirmed"}
}

func (r *resolver) query(ctx context.Context, server, name string, timeout time.Duration) dnsResult {
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return dnsResult{kind: dnsFail, reason: "dns_bad_name"}
	}
	id := uint16(rand.Uint32())
	req, err := buildQuery(id, qname)
	if err != nil {
		return dnsResult{kind: dnsFail, reason: "dns_bad_name"}
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	resp, err := dnsExchange(ctx, "udp", server, req, id, qname, deadline)
	if err == nil && isTruncated(resp) {
		resp, err = dnsExchange(ctx, "tcp", server, req, id, qname, deadline)
	}
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return dnsResult{kind: dnsFail, reason: "canceled"}
		case isLocalErr(err):
			return dnsResult{kind: dnsLocal, msg: "DNS query to " + server + ": " + err.Error()}
		case isTimeout(err):
			return dnsResult{kind: dnsFail, reason: "dns_timeout"}
		case errors.Is(err, syscall.ECONNREFUSED):
			return dnsResult{kind: dnsFail, reason: "dns_resolver_down"}
		}
		return dnsResult{kind: dnsFail, reason: "dns_error"}
	}
	return parseAnswer(resp)
}

// buildQuery returns a TCP-framed query; [2:] is the UDP payload.
func buildQuery(id uint16, q dnsmessage.Name) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 2, 514), dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: q, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	l := len(msg) - 2
	msg[0], msg[1] = byte(l>>8), byte(l)
	return msg, nil
}

func dnsExchange(ctx context.Context, network, server string, req []byte, id uint16, q dnsmessage.Name, deadline time.Time) ([]byte, error) {
	var d net.Dialer
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	conn, err := d.DialContext(dctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if network == "udp" {
		if _, err := conn.Write(req[2:]); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return nil, err
			}
			if validResponse(buf[:n], id, q) {
				return buf[:n], nil
			}
			// stray or garbled packet: ignore it and keep waiting
		}
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, int(lb[0])<<8|int(lb[1]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	if !validResponse(buf, id, q) {
		return nil, errors.New("mismatched DNS response over TCP")
	}
	return buf, nil
}

func validResponse(b []byte, id uint16, q dnsmessage.Name) bool {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || h.ID != id || !h.Response {
		return false
	}
	qq, err := p.Question()
	if err != nil {
		return false
	}
	return qq.Type == dnsmessage.TypeA && qq.Class == dnsmessage.ClassINET &&
		strings.EqualFold(qq.Name.String(), q.String())
}

func isTruncated(b []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	return err == nil && h.Truncated
}

func parseAnswer(b []byte) dnsResult {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return dnsResult{kind: dnsFail, reason: "dns_bad_reply"}
	}
	if err := p.SkipAllQuestions(); err != nil {
		return dnsResult{kind: dnsFail, reason: "dns_bad_reply"}
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		if !h.RecursionAvailable {
			return dnsResult{kind: dnsFail, reason: "dns_not_recursive"}
		}
		return dnsResult{kind: dnsNXDomain}
	case dnsmessage.RCodeServerFailure:
		return dnsResult{kind: dnsFail, reason: "dns_servfail"}
	case dnsmessage.RCodeRefused:
		return dnsResult{kind: dnsFail, reason: "dns_refused"}
	default:
		return dnsResult{kind: dnsFail, reason: "dns_rcode_" + itoa(int(h.RCode))}
	}
	var ips []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return dnsResult{kind: dnsFail, reason: "dns_bad_reply"}
		}
		if ah.Type == dnsmessage.TypeA && ah.Class == dnsmessage.ClassINET {
			a, err := p.AResource()
			if err != nil {
				return dnsResult{kind: dnsFail, reason: "dns_bad_reply"}
			}
			ip := netip.AddrFrom4(a.A)
			dup := false
			for _, x := range ips {
				if x == ip {
					dup = true
					break
				}
			}
			if !dup {
				ips = append(ips, ip)
			}
		} else if err := p.SkipAnswer(); err != nil {
			return dnsResult{kind: dnsFail, reason: "dns_bad_reply"}
		}
	}
	if len(ips) == 0 {
		if !h.RecursionAvailable {
			return dnsResult{kind: dnsFail, reason: "dns_not_recursive"}
		}
		return dnsResult{kind: dnsNoData}
	}
	return dnsResult{kind: dnsOK, ips: ips}
}

// publicIPv4 is false for addresses that are not reachable on the internet
// (private, loopback, link-local such as the cloud metadata server, ...).
// A domain pointing there would otherwise "answer" from inside your own VPS.
func publicIPv4(a netip.Addr) bool {
	if !a.Is4() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalMulticast() {
		return false
	}
	b := a.As4()
	switch {
	case b[0] == 0, b[0] >= 240:
		return false
	case b[0] == 100 && b[1]&0xC0 == 64: // 100.64.0.0/10 carrier-grade NAT
		return false
	case b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2): // 192.0.0.0/24, 192.0.2.0/24
		return false
	case b[0] == 198 && (b[1] == 18 || b[1] == 19): // 198.18.0.0/15
		return false
	case b[0] == 198 && b[1] == 51 && b[2] == 100, b[0] == 203 && b[1] == 0 && b[2] == 113:
		return false
	}
	return true
}
