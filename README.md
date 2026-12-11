# alivecheck

Checks a list of domains and tells you which ones are **alive**.
A domain is ALIVE when its web server sends back **any** HTTP reply, whatever
the code: 200, 301, 403, 500 all count. Everything else is DEAD, with the reason.

Built for millions of domains on a small VPS (tested pinned to 1 CPU core: about
1 ms of CPU and ~100 MB RAM at 2,000 parallel checks) with one goal: **no skipped
domains and no false "dead" results**.

## One-command install (Kali / Debian / Ubuntu)

```bash
wget https://raw.githubusercontent.com/211-029-111-byte/gdfg/alivecheck/install-alivecheck.sh
sudo bash install-alivecheck.sh
```
Then: `alivecheck-bg domains.txt`

## What the installer does

That single file contains the program (Intel/AMD and ARM builds), its source code and
this README. Nothing is downloaded except `tmux`, which comes from your normal package
sources if it's missing. The installer:

- puts the program in `/opt/alivecheck` and adds the commands `alivecheck` and `alivecheck-bg`
- raises network and open-file limits (`/etc/sysctl.d/90-alivecheck.conf`,
  `/etc/security/limits.d/90-alivecheck.conf`); skip this with `--no-tune`
- installs `tmux` if it's missing
- runs a 20-second self-test against google.com, wikipedia.org and a made-up domain
  (skip it with `--no-test`)

Remove everything it added with `sudo bash install-alivecheck.sh --uninstall`.

**The checker runs on a different machine (e.g. a Google Cloud VPS)?** Copy the file
over first, then run the same command there:
```bash
scp install-alivecheck.sh USER@VPS_IP:~
# or: gcloud compute scp install-alivecheck.sh VM_NAME:~ --zone ZONE
```

## Run

```bash
alivecheck-bg domains.txt        # starts in the background; results go to ./results/
alivecheck-bg status             # progress
alivecheck-bg watch              # live view (leave it running with Ctrl+B then D)
alivecheck-bg stop               # stop safely
```
It keeps running after you close the terminal or SSH. To use a different results folder
or options: `alivecheck-bg domains.txt myresults -retries 1`. Or run it in the foreground:
`alivecheck -i domains.txt -o results`.

Results appear in the results folder while it runs:

| file | content |
|---|---|
| `alive.txt` | alive domains, one per line |
| `dead.txt` | dead domains + reason |
| `results.tsv` | every domain: line no., domain, verdict, HTTP code, URL that answered, IP, reason, tries, time |
| `summary.txt` | totals |
| `unknown.txt` | domains that could not be checked because of a problem on *your* machine (normally empty) |
| `run.log` | the progress output (when started with `alivecheck-bg`) |

**Stopped, crashed, or VPS rebooted?** Run the exact same command again. It continues
where it stopped. Nothing is lost or counted twice, and a half-written last line is
repaired automatically.

Every few seconds it prints a progress line with speed and ETA:
```
1,234,567/6,000,000 (20.58%) | alive 712,345 | dead 522,222 | 312/s | checking 1987 | waiting to retry 9,120 | ETA 4h14m
```

## How it avoids skips and false "dead" results

Typical mass checkers lose results for reasons that have nothing to do with the
websites: overloaded DNS, short timeouts, the VPS running out of sockets, a network
blip. alivecheck defends against each one:

- **Every line gets exactly one verdict.** The summary ends with
  `COMPLETE: all N domains have a verdict, none skipped.` You can verify it:
  `results.tsv` has one line per domain in your input.
- **Your own network is watched.** Every 10 s it checks a few always-up sites
  (Google, Cloudflare, Microsoft, ...). If they fail, the problem is on your side.
  All checks pause until things work again, and checks that overlapped the problem are
  repeated, not counted. A "dead" verdict is only written after the next healthy
  check confirms the network was fine.
- **Retries are spaced out:** 3 tries per domain by default, 2 and 4 minutes apart,
  with longer timeouts each time (8/12/16 s connect, 15/22/30 s for the reply).
  A busy server gets a fair chance.
- **"Domain does not exist" is double-checked** with a second DNS provider (Google
  and Cloudflare by default). DNS timeouts and SERVFAIL are retried, never trusted.
- **https and http are both tried.** https starts first, and http joins after 2 s
  or as soon as https fails. The first reply wins. Expired or self-signed
  certificates and old TLS 1.0 servers still count as alive.
- **www fallback:** if `example.com` has no address or does not answer, it also
  tries `www.example.com`. The URL column shows which one answered.
- **Problems on this machine are not blamed on websites.** "Too many open files",
  "no free ports" and a full connection-tracking table are detected and the check
  is repeated. Speed is reduced automatically if the open-files limit is low.
- **Gentle on shared hosting:** at most 16 connections to one IP at a time, so parking
  and hosting providers don't rate-limit you. If an IP that answered moments ago
  suddenly stops, those failures are not counted (the server had a hiccup, not the
  domain).
- **No false alives:** domains pointing to private or local IPs (127.0.0.1, 10.x,
  the cloud metadata IP 169.254.169.254, ...) are DEAD, not "alive" because your own
  VPS answered.

**What "accurate" can and cannot mean.** It can guarantee no skips, and that problems
on your side don't create false deads. It cannot see a site that is down for the
whole retry window, a site that blocks Google Cloud IPs, or an IPv6-only site (GCP
VMs are IPv4 by default). From your VPS those really are unreachable, so the reason
column says what happened.

## Speed for 6 million a day

6M/day is 70 domains per second on average. Defaults: 2,000 parallel checks, at most
500 new checks started per second. Dead domains are what take time: each waits out
its timeouts, 3 times. Rough expectation on the real internet is **150–400 domains/s**,
so **about 4–11 hours for 6M**, depending on how many of your domains are dead. The
ETA in the progress line tells you for your list.

- Faster: `-c 3000` (more in parallel) or `-retries 1` (2 tries instead of 3,
  slightly less sure about "dead").
- Keep `-rate` at 1000 or less with the default DNS servers. Google Public DNS
  throttles above 1,500 queries/s per IP.
- Remove duplicate lines first if your list may have them: `sort -u domains.txt -o domains.txt`

## Options

```
-i file           input, one domain per line (URLs, Unicode domains and IPv4 are fine;
                  blank lines and lines starting with # are ignored)
-o folder         output folder (default "results"; same folder again = resume)
-c 2000           checks running at the same time
-rate 500         max checks started per second (0 = no limit)
-retries 2        extra tries before "dead" (spread out in time)
-retry-delay 2m   wait before the 1st retry (2nd waits 2x)
-timeout 8s       connect/TLS timeout on the first try (retries use up to 2x)
-read-timeout 15s wait for the HTTP reply on the first try (retries use up to 2x)
-dns-timeout 5s   one DNS query
-resolvers ...    DNS servers (default 8.8.8.8,1.1.1.1,8.8.4.4,1.0.0.1), comma list or file.
                  Use resolvers from at least two companies so "does not exist" gets a real
                  second opinion. On Google Cloud you can add 169.254.169.254.
-www=true         also try www.<domain> when the bare domain fails
-per-ip 16        max simultaneous connections to one IP
-canary ...       always-up sites used to watch YOUR network ("off" disables, not recommended)
-ua "..."         User-Agent (default: a current Chrome)
```

Dead reasons in `dead.txt` / `results.tsv`:

| reason | meaning |
|---|---|
| `dns_nxdomain` | domain does not exist (confirmed by 2 resolvers) |
| `dns_no_a_record` | domain exists but has no IPv4 address (and www has none either) |
| `dns_servfail`, `dns_timeout`, ... | DNS for the domain is broken (on every try) |
| `dns_private_ip` | points to a private/local address |
| `https=connect_refused,http=connect_refused` | the IP exists but nothing listens on 80/443 |
| `https=connect_timeout,http=connect_timeout` | the IP does not answer at all |
| `https=tls_timeout,http=read_timeout` (and similar) | connects, but never sends an HTTP reply |
| `invalid_domain` | the line is not a domain |

## Other notes

- Give the VM its own **external IP**. Don't send this traffic through Cloud NAT,
  which has small per-VM port limits.
- Only response headers are read. Page bodies are never downloaded, so traffic stays small.
- Two runs can't write to the same folder at once (it's locked).

## Manual install (tarball) and building from source

This repo also has `alivecheck-bg`, `setup-vps.sh` (the same system tuning as the
installer, `sudo ./setup-vps.sh`) and the source in `src/`.

Building needs Go 1.22+ and nothing else:
```bash
cd src
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o alivecheck .
go test .
```
`internal/dnsmessage` is Go's own DNS message package (BSD license), copied from
the Go source tree so the build needs no downloads.

## Prefer an existing tool?

ProjectDiscovery's **httpx** is the usual off-the-shelf choice:
```bash
httpx -l domains.txt -probe -sc -t 300 -rl 300 -timeout 15 -retries 2 -r 8.8.8.8,1.1.1.1 -s -o httpx.txt
```
`-probe` prints SUCCESS/FAILED for every host, so failures are visible rather than
silently missing. It does not watch your own network or double-check
"does not exist" with a second resolver. Those two features are the main reason
alivecheck exists.
