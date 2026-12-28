# Release notes

## v1.0.0 - 2026-12-28

First tagged release. The tool code is the code from commit `eae114b`
("Initial commit: headeraudit"), unchanged. What this release adds is what makes
the score checkable:

- **CI**: `.github/workflows/ci.yml` runs the 12 offline unit tests on Python 3.8
  through 3.13 on every push and pull request. The suite touches no network, so
  CI is deterministic.
- **Write-up**: `WRITEUP.md` records the scoring arithmetic, two real audits with
  their numbers, and the cases where the score is misleading.
- **README**: the scoring formula is now stated as the code computes it, and the
  Limits section explains the three ways a score can mislead.

### What it does

One GET request, one TLS handshake and one `http://` probe, then a pass/warn/fail
line for each of fifteen controls covering security headers, cookie flags, TLS
version, certificate expiry and the HTTPS redirect. Scored out of 100 with a
letter grade.

### Verified in this release

- 12 unit tests pass on Python 3.10.12.
- `https://servix-rouge.vercel.app`: 93/100, grade A, TLSv1.3,
  TLS_AES_128_GCM_SHA256, CSP warned for `unsafe-inline` and `unsafe-eval`.
- `https://amr-sherif-11.github.io/portfolio/`: 53/100, grade D, five failures
  (CSP, X-Content-Type-Options, Clickjacking, Referrer-Policy, Redirect chain).
- Score arithmetic checked directly: 15 weights totalling 115, one warning on the
  15-point CSP gives 93.

### Known limits

One page per run. Presence of a header is not strength of a policy. The
denominator shrinks when a site sets no cookies. A `http://` origin that answers
404 fails the redirect check. A certificate the client rejects ends the run with
exit code 2 instead of an "expired" line.

### Upgrade notes

First release. Nothing to upgrade from.

### Install

```bash
git clone https://github.com/Amr-Sherif-11/headeraudit.git
cd headeraudit
python3 headeraudit.py https://example.com
```
