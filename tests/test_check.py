import contextlib, datetime as dt, email.message, importlib.machinery, importlib.util, io, pathlib, unittest, urllib.error
from unittest import mock

PATH = pathlib.Path(__file__).parents[1] / "plugins/security_txt/libexec/check_security_txt"
loader = importlib.machinery.SourceFileLoader("check", str(PATH))
check = importlib.util.module_from_spec(importlib.util.spec_from_loader("check", loader))
loader.exec_module(check)

NOW = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
LEVELS = (30 * 86400, 7 * 86400)
URL = "https://example.com/.well-known/security.txt"
GOOD = "# hi\nContact: mailto:a@example.com\nExpires: 2026-06-01T00:00:00Z\n"


def state(text, **kw):
    results, _ = check.evaluate(text, NOW, LEVELS, **kw)
    return max((r[0] for r in results), key=check.SEVERITY.__getitem__)


def run(args=(), answer=None, error=None):
    out = io.StringIO()
    with mock.patch.object(check, "fetch", side_effect=error, return_value=answer), contextlib.redirect_stdout(out):
        code = check.main(["--host", "example.com", *args], now=NOW)
    return code, out.getvalue().strip()


class Evaluate(unittest.TestCase):
    def test_good(self):
        self.assertEqual(state(GOOD), 0)

    def test_expiry_levels(self):
        for day, want in (("2026-02-01", 0), ("2026-01-20", 1), ("2026-01-05", 2), ("2025-12-31", 2)):
            self.assertEqual(state(GOOD.replace("2026-06-01", day)), want, day)

    def test_no_levels_still_reports_expired(self):
        text = GOOD.replace("2026-06-01", "2025-12-31")
        self.assertIn((2, "Expired 1 day ago, on 2025-12-31"), check.evaluate(text, NOW)[0])

    def test_offsets_and_fractions(self):
        for value in ("2026-01-01T02:00:00+02:00", "2026-01-01t00:00:00.5z"):
            self.assertEqual(check.parse_time(value), NOW)
        for value in ("2026-01-01", "2026-13-01T00:00:00Z", "tomorrow", "2026-01-01 00:00:00Z"):
            self.assertIsNone(check.parse_time(value))

    def test_missing_fields(self):
        self.assertEqual(state("Contact: mailto:a@example.com"), 2)
        self.assertEqual(state("Expires: 2026-06-01T00:00:00Z"), 2)

    def test_twice(self):
        self.assertEqual(state(GOOD + "Expires: 2026-07-01T00:00:00Z"), 2)
        self.assertEqual(state(GOOD + "Preferred-Languages: en\nPreferred-Languages: lt"), 1)

    def test_uri(self):
        self.assertEqual(state(GOOD + "Policy: http://example.com/p"), 1)
        self.assertEqual(state(GOOD + "Contact: a@example.com"), 1)
        self.assertEqual(state(GOOD + "Contact: tel:+1-201-555-0123"), 0)

    def test_canonical(self):
        self.assertEqual(state(GOOD + "Canonical: " + URL, url=URL), 0)
        self.assertEqual(state(GOOD + "Canonical: https://other.example/x", url=URL), 1)

    def test_bad_line_and_unknown_field(self):
        self.assertEqual(state(GOOD + "hello world"), 1)
        self.assertEqual(state(GOOD + "X-Extra: yes"), 0)

    def test_signed(self):
        text = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + GOOD +
                "- -- \n-----BEGIN PGP SIGNATURE-----\n\nabc=\n-----END PGP SIGNATURE-----\n")
        self.assertEqual(check.parse(text)[0], check.parse(GOOD)[0])


class Main(unittest.TestCase):
    def test_ok_with_perfdata(self):
        code, out = run(["--expires", "2592000", "604800"], (GOOD.encode(), "text/plain", URL))
        self.assertEqual(code, 0)
        self.assertEqual(out, "1 contact, Expires in 151 days, on 2026-06-01"
                              " | security_txt_remaining=13046400s;2592000:;604800:")

    def test_content_type_and_redirect(self):
        code, out = run([], (GOOD.encode(), "text/html", "https://www.example.com/s"))
        self.assertEqual(code, 1)
        self.assertIn("Redirected to https://www.example.com/s", out)

    def test_missing_state(self):
        gone = urllib.error.HTTPError(URL, 404, "x", email.message.Message(), None)
        self.assertEqual(run([], error=gone)[0], 2)
        self.assertEqual(run(["--missing-state", "1"], error=gone)[0], 1)

    def test_errors(self):
        broken = urllib.error.HTTPError(URL, 500, "x", email.message.Message(), None)
        self.assertEqual(run(["--missing-state", "0"], error=broken)[0], 2)
        self.assertEqual(run([], error=urllib.error.URLError("refused")), (2, f"Cannot read {URL}: refused (!!)"))
        self.assertEqual(run([], error=TimeoutError("timed out"))[0], 2)

    def test_binary_and_size(self):
        self.assertEqual(run([], (b"\xff\xfe\x00", "text/plain", URL))[0], 2)
        self.assertEqual(run([], (b"a" * (check.MAX_BYTES + 1), "text/plain", URL))[0], 2)

    def test_no_pipe_in_text(self):
        out = run([], (GOOD.encode(), "a|b", URL))[1]
        self.assertEqual(out.count("|"), 1)


class Redirect(unittest.TestCase):
    def test_http_refused(self):
        with self.assertRaises(urllib.error.URLError):
            check.HttpsOnly().redirect_request(None, None, 302, "", {}, "http://example.com/")


if __name__ == "__main__":
    unittest.main()
