import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import headeraudit as ha


class CookieTests(unittest.TestCase):
    def test_flags_are_parsed(self):
        cookies = ha.parse_cookies([
            ("Set-Cookie", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ("Set-Cookie", "theme=dark; Path=/"),
        ])
        self.assertTrue(cookies[0]["secure"])
        self.assertTrue(cookies[0]["httponly"])
        self.assertEqual(cookies[0]["samesite"], "Lax")
        self.assertFalse(cookies[1]["secure"])

    def test_no_cookies(self):
        self.assertEqual(ha.parse_cookies([("Content-Type", "text/html")]), [])


class HeaderMapTests(unittest.TestCase):
    def test_lowercases_and_keeps_all_values(self):
        headers = ha.header_map([("X-Test", "a"), ("X-Test", "b")])
        self.assertEqual(headers["x-test"], ["a", "b"])


class ScoreTests(unittest.TestCase):
    def test_all_pass_is_a(self):
        checks = [ha.Check(name, "pass", "") for name in ha.WEIGHTS]
        self.assertEqual(ha.score_checks(checks), (100, "A"))

    def test_all_fail_is_f(self):
        checks = [ha.Check(name, "fail", "") for name in ha.WEIGHTS]
        self.assertEqual(ha.score_checks(checks), (0, "F"))

    def test_warn_costs_less_than_fail(self):
        warn = [ha.Check("HTTPS", "pass", ""), ha.Check("CSP", "warn", "")]
        fail = [ha.Check("HTTPS", "pass", ""), ha.Check("CSP", "fail", "")]
        self.assertGreater(ha.score_checks(warn)[0], ha.score_checks(fail)[0])


class RunChecksTests(unittest.TestCase):
    def checks(self, headers, url="https://example.com/"):
        tls = {"version": "TLSv1.3", "not_after": "Jan  1 00:00:00 2030 GMT"}
        return {c.name: c for c in ha.run_checks(url, 200, headers, [(url, 200)], tls)}

    def test_good_headers_pass(self):
        checks = self.checks([
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
        ])
        self.assertEqual(checks["HSTS"].status, "pass")
        self.assertEqual(checks["CSP"].status, "pass")
        self.assertEqual(checks["X-Content-Type-Options"].status, "pass")
        self.assertEqual(checks["Clickjacking"].status, "pass")

    def test_missing_headers_fail(self):
        checks = self.checks([])
        self.assertEqual(checks["HSTS"].status, "fail")
        self.assertEqual(checks["CSP"].status, "fail")
        self.assertEqual(checks["X-Content-Type-Options"].status, "fail")

    def test_weak_csp_is_a_warning(self):
        checks = self.checks([("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")])
        self.assertEqual(checks["CSP"].status, "warn")

    def test_insecure_cookie_fails(self):
        checks = self.checks([("Set-Cookie", "sid=abc; Path=/")])
        self.assertEqual(checks["Cookie Secure"].status, "fail")


class DateTests(unittest.TestCase):
    def test_expired_certificate_is_negative(self):
        self.assertLess(ha.days_until("Jan  1 00:00:00 2000 GMT"), 0)

    def test_unparseable_date_returns_none(self):
        self.assertIsNone(ha.days_until("not a date"))


if __name__ == "__main__":
    unittest.main()
