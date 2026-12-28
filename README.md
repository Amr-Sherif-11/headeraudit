# headeraudit

[![CI](https://github.com/Amr-Sherif-11/headeraudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Amr-Sherif-11/headeraudit/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Amr-Sherif-11/headeraudit)](https://github.com/Amr-Sherif-11/headeraudit/releases)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)

Audit the HTTP security headers, cookie flags and TLS setup of a site with one
request. Scores the result out of 100 and tells you what to fix first.

Design notes, measured results and known limits: [WRITEUP.md](WRITEUP.md).

## The problem

Most small sites are missing the same handful of response headers, and nobody
notices because nothing breaks. A missing `Content-Security-Policy` turns one
injected script into full account takeover. A cookie without `Secure` travels
over plain HTTP. An old TLS version is still accepted by the server long after
the browser stopped showing a padlock problem. Checking this by hand means
opening devtools, reading a dozen header names and guessing which ones matter.

`headeraudit` does one GET, reads what came back, and gives a pass/warn/fail
line per control with the reason.

## What it checks

| Check | Weight | Passing looks like |
| --- | --- | --- |
| HTTPS | 20 | the page is served over TLS |
| HSTS | 10 | `max-age` of at least 180 days, `includeSubDomains` |
| CSP | 15 | present, no `unsafe-inline` and no `unsafe-eval` |
| X-Content-Type-Options | 8 | `nosniff` |
| Clickjacking | 8 | `X-Frame-Options: DENY` or CSP `frame-ancestors` |
| Referrer-Policy | 5 | set, and not `unsafe-url` |
| Permissions-Policy | 3 | present |
| Server header | 3 | does not reveal a version number |
| X-Powered-By | 3 | not set |
| Cookie Secure / HttpOnly / SameSite | 5 / 4 / 4 | set on every cookie (only checked when the response sets a cookie) |
| TLS version | 12 | TLS 1.2 or 1.3 |
| Certificate | 10 | valid for more than 14 days |
| Redirect chain | 5 | `http://` redirects to `https://` |

Fifteen controls, 115 points in total when a cookie is present and 102 when the
response sets none.

Score is `100 * (1 - lost / total)`, where a failure costs its full weight and a
warning costs half of it, and `total` is the sum of the weights of the checks
that actually ran. Grades: A 90+, B 75+, C 60+, D 40+, F below 40.

## Install

Python 3.8 or newer, standard library only:

```bash
git clone https://github.com/Amr-Sherif-11/headeraudit.git
cd headeraudit
python3 headeraudit.py --help
```

## Usage

```bash
python3 headeraudit.py https://example.com
python3 headeraudit.py example.com --verbose       # also print raw headers
python3 headeraudit.py https://example.com --json  # for a report or a dashboard
```

`--timeout` sets the socket timeout (default 10 seconds). Exit code `2` means
the request itself failed (DNS, connection, or a certificate the client will not
accept); exit code `0` means the audit ran, whatever the score.

## Example run

Real output against one of my own projects, a Next.js app on Vercel, on
2026-12-28:

```text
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

That run is also a useful example of the tool doing its job: the grade is high
but the CSP still allows `unsafe-inline` and `unsafe-eval`, which is exactly the
kind of thing a report should say out loud instead of hiding behind a good
score.

The same tool on my portfolio, which is static HTML on GitHub Pages, scores
53/100 grade D: no CSP, no `X-Content-Type-Options`, no clickjacking protection,
no `Referrer-Policy`, and `http://` answers 404 instead of redirecting. Both runs
are recorded in [WRITEUP.md](WRITEUP.md).

## How it works

It opens one HTTPS connection, sends a plain GET with its own user agent, keeps
the response headers, then opens a second connection to read the negotiated TLS
version and the certificate. Finally it asks the `http://` origin once, to see
whether plain HTTP upgrades to HTTPS. Nothing else: no crawling, no form
submission, no payloads, no authentication attempts.

## Limits

One page, one request. It does not audit every route, it does not test for
injection or authentication problems, and a header being present does not prove
the policy behind it is well designed (a CSP of `default-src *` passes the
presence check). Treat the score as a starting point for review, not a security
certificate. Some hosts add headers at the CDN edge, so a good result here is
about what the internet sees, not necessarily about your application code.

Three scoring details worth knowing before you compare two scores:

- The denominator is the total weight of the checks that ran, so a site that
  sets no cookies is scored out of 102 instead of 115 and each failure costs
  slightly more.
- A host that answers `http://` with a 404 instead of a redirect fails the
  redirect check even when it only ever serves HTTPS. GitHub Pages behaves this
  way.
- A certificate the client refuses to verify makes the request fail with exit
  code 2, so the report never gets to say "expired"; check the certificate
  separately when a site fails that way.

## Tests

```bash
python3 -m unittest discover -p 'test_*.py'
```

12 unit tests cover cookie parsing, header mapping, the scoring maths and the
header checks. They run offline: nothing in the suite touches the network.
GitHub Actions runs them on Python 3.8 through 3.13 on every push and pull
request.

## Authorized use

Audit systems you own or have written permission to test. A GET of a public
homepage is harmless, but the rule is the same: permission first.

## License

MIT, see `LICENSE`.

---

## بالعربي

**المشكلة:** أغلب المواقع الصغيرة ناقصها نفس شوية الهيدرز، ومحدش بياخد باله لأن مفيش حاجة بتقع. غياب `Content-Security-Policy` بيخلي سكربت واحد محقون يبقى سيطرة كاملة على الحساب. كوكي من غير `Secure` بيسافر على HTTP عادي. نسخة TLS قديمة بتفضل مقبولة على السيرفر بعد ما المتصفح بطّل يشتكي. ومراجعة ده بإيدك معناه تفتح devtools وتقرا عشرات أسماء هيدرز وتخمن إيه المهم.

الأداة بتعمل طلب GET واحد، وتقرا اللي رجع، وبتطلع سطر pass/warn/fail لكل بند مع السبب، ودرجة من 100.

**بتفحص إيه:** HTTPS، وHSTS، وCSP، و`X-Content-Type-Options`، والحماية من clickjacking، و`Referrer-Policy`، و`Permissions-Policy`، وهيدر السيرفر و`X-Powered-By`، وأعلام الكوكيز (Secure / HttpOnly / SameSite)، ونسخة TLS، وحالة الشهادة، وتحويل `http` لـ `https`. خمسة عشر بند، مجموع أوزانهم 115 لما يكون فيه كوكي، و102 لما مفيش.

**التشغيل:**

```bash
python3 headeraudit.py https://example.com
python3 headeraudit.py example.com --verbose
python3 headeraudit.py https://example.com --json
```

**طريقة الحساب:** الدرجة = 100 × (1 - المفقود ÷ المجموع). البند الفاشل بيخصم وزنه كامل، والتحذير بيخصم نص الوزن، والمجموع هو أوزان البنود اللي اشتغلت فعلاً. التقديرات: A من 90، B من 75، C من 60، D من 40، وأقل من كده F.

**الحدود:** صفحة واحدة وطلب واحد. مش بتراجع كل المسارات، ومش بتختبر حقن ولا مشاكل تسجيل الدخول، ووجود هيدر مش معناه إن السياسة اللي جواه سليمة (CSP بـ `default-src *` هتعدي اختبار الوجود). اعتبر الدرجة بداية للمراجعة مش شهادة أمان.

وخد بالك من تلات تفاصيل في الحساب: المجموع بيتغير لو الموقع مش بيحط كوكيز، فالخصم بيبقى أكبر شوية. والموقع اللي بيرد على `http://` بـ 404 بدل التحويل بيفشل في بند التحويل حتى لو شغال بـ HTTPS بس (ده اللي بيحصل في GitHub Pages). والشهادة اللي العميل مش بيقبلها بتخلي الطلب نفسه يفشل بكود 2، فالدرجة مش بتطلع أصلاً.

**الاستخدام المصرح:** على أنظمة تملكها أو مصرح لك باختبارها.

**الترخيص:** MIT.
