# redcheck

Finds the sites in a domain list that **redirect to one of your paths**, for example
`/home/index.php` or `/wordpress`. Each match is printed on screen and saved to `redpath.txt`.
Sites that don't redirect there are skipped quietly. Every domain still gets a result, so
nothing is missed.

It uses the same engine as alivecheck: no skipped domains, problems on your own machine
are never blamed on a site, and it resumes after a crash.

## One-command install (Kali / Debian / Ubuntu)

```bash
wget https://raw.githubusercontent.com/211-029-111-byte/gdfg/redcheck/install-redcheck.sh
sudo bash install-redcheck.sh
printf '/home/index.php\n/wordpress\n' > urls.txt
redcheck -i domains.txt -p urls.txt
```

![redcheck running](screenshots/redcheck-midrun.png)

## What the installer does

That one file contains the program (Intel/AMD and ARM builds), the source and this README.
It installs the commands `redcheck` and `redcheck-bg`, raises network and open-file limits
(skip that with `--no-tune`), installs `tmux` if missing, and runs a 20-second self-test
(skip it with `--no-test`). Remove everything it added: `sudo bash install-redcheck.sh --uninstall`.

## Use

1. Put the paths you're looking for in a file, one per line, for example `urls.txt`:
   ```
   /home/index.php
   /wordpress
   ```
2. Run it:
   ```bash
   redcheck -i domains.txt -p urls.txt
   ```
A colourful progress bar stays at the bottom of the screen, and matches scroll above it:
```
 ✔ MATCH  example.com  →  https://example.com/home/index.php  302 · /home/index.php
 ⠹ redcheck  ████████████▊░░░░░░░░░░░░░░░░░░░░░   48.3%  2,898,123/6,000,000
   match 1,204 · 312/s · ETA 4h12m · redirect 845,221 · no-redirect 1,103,322 · dead 948,376 · retry 9,120
```

**Keep it running after you close the terminal or SSH:**
```bash
redcheck-bg -i domains.txt -p urls.txt      # start (same command again = resume)
redcheck-bg status                          # progress
redcheck-bg watch                           # live view (leave with Ctrl+B then D)
redcheck-bg stop                            # stop safely
```
Ctrl+C, a crash or a reboot loses nothing. Run the same command again and it continues.

## Path rules (urls.txt)

| line | matches redirects to |
|---|---|
| `/home/index.php` | exactly that path (any query string, any upper/lower case) |
| `/wordpress` | `/wordpress`, `/wordpress/` and anything below it, but not `/wordpress2` |
| `/*/index.php` | `*` is a wildcard: `/home/index.php`, `/site/index.php`, ... |
| `index.php` | no leading `/`: that text anywhere in the path |
| `/index.php?page=home` | path plus the start of the query string |
| `https://example.com/new` | redirect URLs that start with this |

Paths can also be given directly: `-p /home/index.php,/wordpress`.

## Results (in `redcheck-results/`, change with `-o`)

| file | content |
|---|---|
| `redpath.txt` | the matching redirect URLs, one per line |
| `all.tsv` | every domain: line, domain, verdict, matched URL, path, redirect type, first redirect, final URL, final HTTP code, note, tries, time |
| `summary.txt` | totals |

The verdicts in `all.tsv`:
- `MATCH`: redirects to one of your paths.
- `REDIRECT`: redirects somewhere else.
- `NOREDIRECT`: answers without redirecting.
- `DEAD`: no answer, or the domain doesn't exist.
- `UNKNOWN`: a problem on your machine (normally 0).

## How it checks

- **Both https:// and http://** are opened at the same time, because a site can behave
  differently on each. If http:// just sends you to https://, the two share the work,
  so the page isn't fetched twice.
- **Every kind of redirect is followed**, up to 10 in a row (`-hops`):
  - HTTP 301, 302, 303, 307 and 308
  - the `Refresh:` header
  - `<meta http-equiv="refresh">` in the page
  - simple JavaScript redirects (`location.href = "..."`, `location.replace(...)`)

  Relative targets (`home/index.php`, `//cdn.site.com/x`) are resolved the way a browser
  does. "103 Early Hints" replies are skipped to get to the real answer.
- **Every hop is compared** with your paths, so a match is found even after
  `http → https → www → /home/index.php`. The match counts even if the target page is
  down, because the site still redirects there.
- **A wrong certificate means the wrong site.** On shared hosting, https:// sometimes shows
  the server's default site with another site's certificate. A browser would show an
  error there, so redcheck trusts the http:// answer instead. The note says so.
- **Your server is protected.** Redirects to private addresses (127.0.0.1, 10.x,
  192.168.x, the cloud metadata address 169.254.169.254) are matched by their URL but
  never opened.
- **Same reliability as alivecheck:**
  - "Does not exist" answers are double-checked with a second DNS provider.
  - Failures are retried 3 times, minutes apart, with longer timeouts each time.
  - A chain that breaks half-way is retried, not given up on.
  - Everything pauses while your own network has a problem.
  - Local errors ("too many open files") are repeated, never blamed on a site.
  - At most 16 connections go to one IP at a time.
  - The `www.` version is tried when the bare domain doesn't answer.

**What it can't see:**
- Redirects that only happen after running a page's full JavaScript (computed URLs,
  frameworks), or that need cookies or a login.
- Redirects that depend on your country or IP.
- A `<meta>` refresh placed after the first 16 KB of a page (raise `-body`).

## Speed

Tested pinned to one CPU core: about 400+ domains per second, held there by the default
limit of 500 checks per second (`-rate`). On the real internet, dead and slow sites
decide the speed: roughly 150–400 domains per second, which is 4–11 hours for 6 million.
The ETA on the bar shows the real number for your list.

Useful options:
- `-c 3000`: more domains at once.
- `-retries 1`: faster, slightly less thorough.
- `-body 0`: HTTP redirects only.
- `-plain`: no live bar.
- `-ascii`: if your terminal shows boxes instead of symbols.

Keep `-rate` at 1000 or less with the default DNS servers.

## Building from source

Needs Go 1.22+, nothing else: `cd src && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o redcheck . && go test .`
`internal/dnsmessage` is Go's own DNS package (BSD license), copied in so the build needs no downloads.
