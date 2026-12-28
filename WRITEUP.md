# headeraudit: one request, a score, and what the score hides

`headeraudit` makes one GET request to a site and reports how it is configured
for defence: security headers, cookie flags, TLS version, certificate state and
the HTTPS redirect. It gives a pass/warn/fail line per control and a score out
of 100.

Everything below was measured on 2026-12-28 against commit `eae114b`. Both live
audits are of my own sites. The commands are at the end.

## The problem

Header configuration is the part of security that is invisible until it matters.
A missing `Content-Security-Policy` turns any injected script into full control
of the page. A cookie without `Secure` is sent over plain HTTP on the first
`http://` link a user clicks. An old TLS version stays accepted on the server
long after browsers stopped complaining.

Checking it by hand is twelve lookups in devtools and a judgement call about
which ones are worth fixing. That is enough friction that it does not happen on
a side project.

## How it works

```
URL
  -> GET, following up to 5 redirects, default TLS verification
  -> second connection: negotiated TLS version, cipher, certificate
  -> checks over the response headers (15 controls, weighted)
  -> one probe of the http:// origin for the redirect check
  -> score = 100 * (1 - lost / total), grade A to F
```

## Design decisions

**One GET, and nothing that looks like an attack.** The tool sends a GET of the
path you give it with `User-Agent: headeraudit/1.0.0 (authorized security header
check)`. No crawling, no forms, no payloads, no login attempts. That keeps it
usable against a production site you own without a maintenance window, and it
keeps the authorization question simple.

**Separate connection for TLS.** The header response and the TLS handshake are
read on two connections, so the TLS report does not depend on what the HTTP
client negotiated. It costs one extra handshake and removes an ambiguity.

**Weights that reflect consequence, not neatness.** HTTPS and CSP carry the most
weight (20 and 15) because they are the two that change what an attacker can do
with an injected script. `Permissions-Policy` carries 3 because a missing one is
usually a hardening gap rather than an exposure. A warning costs half a failure,
which is the right shape for "present but weak": HSTS without
`includeSubDomains`, a CSP that allows `unsafe-inline`.

**Report the reason, not just the verdict.** Every line carries the evidence:
`max-age=63072000, includeSubDomains`, `present but allows unsafe-inline,
unsafe-eval`, `http:// answers with HTTP 404 instead of redirecting to HTTPS`.
The score is the summary; the lines are what someone acts on.

**Exit code 2 for a failed request.** A score is meaningless if the request
never completed, so a DNS, connection or certificate-verification failure exits
2 with the reason on stderr instead of printing a zero.

## Measured behaviour

### A Next.js app on Vercel

```
$ python3 headeraudit.py https://servix-rouge.vercel.app
headeraudit 1.0.0 - https://servix-rouge.vercel.app (HTTP 200)
TLS TLSv1.3  cipher TLS_AES_128_GCM_SHA256
certificate valid until Jan 29 11:46:09 2027 GMT

CHECK                    RESULT DETAIL
HTTPS                    PASS   served over TLS
HSTS                     PASS   max-age=63072000, includeSubDomains
CSP                      WARN   present but allows unsafe-inline, unsafe-eval
X-Content-Type-Options   PASS   nosniff
Clickjacking             PASS   X-Frame-Options: deny
Referrer-Policy          PASS   strict-origin-when-cross-origin
Permissions-Policy       PASS   present
Server header            PASS   Vercel
X-Powered-By             PASS   not set
TLS version              PASS   TLSv1.3
Certificate              PASS   valid for 32 more days
Redirect chain           PASS   http:// redirects to https://servix-rouge.vercel.app/

score 93/100  grade A

Authorized use only: audit systems you own or have written permission to test.
```

Twelve checks ran (the response set no cookie, so the three cookie checks were
not scored), eleven passed and one warned. The warning is the useful part: the
policy exists, so a presence-only check would call this a clean site, and the
CSP still allows `unsafe-inline` and `unsafe-eval`, which is most of what a CSP
is for.

The arithmetic checks out by hand: the twelve checks that ran carry 102 points,
a warning on the 15-point CSP costs 7.5, and `100 * (1 - 7.5/102)` is 92.6,
reported as 93.

### A static site on GitHub Pages

```
$ python3 headeraudit.py https://amr-sherif-11.github.io/portfolio/
headeraudit 1.0.0 - https://amr-sherif-11.github.io/portfolio/ (HTTP 200)
TLS TLSv1.3  cipher TLS_AES_128_GCM_SHA256
certificate valid until Feb 26 23:45:44 2027 GMT

CHECK                    RESULT DETAIL
HTTPS                    PASS   served over TLS
HSTS                     WARN   max-age=31556952, no includeSubDomains
CSP                      FAIL   Content-Security-Policy missing
X-Content-Type-Options   FAIL   missing or 'absent'
Clickjacking             FAIL   no X-Frame-Options and no frame-ancestors
Referrer-Policy          FAIL   missing
Permissions-Policy       WARN   missing
Server header            PASS   GitHub.com
X-Powered-By             PASS   not set
TLS version              PASS   TLSv1.3
Certificate              PASS   valid for 60 more days
Redirect chain           FAIL   http:// answers with HTTP 404 instead of redirecting to HTTPS

score 53/100  grade D
fix first: CSP, X-Content-Type-Options, Clickjacking, Referrer-Policy, Redirect chain

Authorized use only: audit systems you own or have written permission to test.
```

Five failures and two warnings out of 102 points: 41 points of failures plus 6.5
points of warnings lost gives `100 * (1 - 47.5/102)` = 53.4, reported as 53.

Three of the five failures are things the site owner controls with a `<meta>`
tag or a hosting config. The redirect failure is different: GitHub Pages answers
`http://amr-sherif-11.github.io/...` with a 404 instead of a 301 to the HTTPS
URL, so the check fails even though the site is HTTPS-only in practice. That is
a real finding about the host, and it is also the kind of result a reviewer
should not read as "this site is served over HTTP".

## Where the score misleads

Three things the number hides, all checked against the code:

1. **The denominator moves.** Cookie checks (5 + 4 + 4 = 13 points) are only
   added when the response sets a `Set-Cookie` header. A site with no cookies is
   scored out of 102 instead of 115, so the same five failures cost a little
   more than they would on a site with a session cookie. Two scores are only
   comparable when the same checks ran.
2. **The formula in the old README was wrong.** It said the score is
   `100 - (failed weights + half of warned weights)`. The code computes
   `100 * (1 - lost / total)`. On the servix run the two formulas happen to
   agree; they diverge as soon as more checks fail. The README now states the
   code's version.
3. **An expired certificate cannot produce an "expired" line.** `fetch()` uses a
   default SSL context, so a certificate the client will not verify raises
   before any check runs, and the tool exits 2 with a request failure. The
   `days_until` branch that formats "expired N days ago" is therefore
   unreachable from the CLI. The right behaviour is a clear "certificate
   rejected: <reason>" message instead of a generic failure, and that is a change
   for the next version, not something to claim today.

## Limits

One page, one request. It does not audit every route, it does not test for
injection or authentication problems, and a header being present does not prove
the policy behind it is good: `Content-Security-Policy: default-src *` passes the
presence check. Headers added at a CDN edge are what the internet sees, which may
not be what the application sets. There is no support for authenticated pages, so
a dashboard behind a login cannot be audited with this.

## What I would do differently

1. **Fix the denominator.** Score all fifteen controls always, and treat "no
   cookies" as not applicable rather than removing 13 points from the total, so
   two scores mean the same thing.
2. **Grade CSP strength, not just presence.** `default-src *`, a missing
   `frame-ancestors`, and `script-src 'unsafe-inline'` are three different
   exposures, and the current check only sees the last one.
3. **Turn a rejected certificate into its own report** with the verification
   error, instead of exit 2 with a one-line message.
4. **Add `--no-redirect-probe`** for hosts that answer `http://` with 404, so the
   operator can score the rest without a finding they cannot fix.

## Reproducing this

```bash
git clone https://github.com/Amr-Sherif-11/headeraudit.git && cd headeraudit
python3 -m unittest discover -p 'test_*.py'          # 12 tests, offline
python3 headeraudit.py https://servix-rouge.vercel.app
python3 headeraudit.py https://amr-sherif-11.github.io/portfolio/
python3 headeraudit.py https://servix-rouge.vercel.app --json | jq '.score, .grade'
```

Certificate day counts and header values on live hosts change over time; the
numbers above are from 2026-12-28.
