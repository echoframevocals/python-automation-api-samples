import unittest

from automation_samples import clean_csv, redact_secrets, retry, safe_filename


class SamplesTest(unittest.TestCase):
    def test_retry_eventually_succeeds(self):
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                raise RuntimeError("temporary")
            return "ok"

        self.assertEqual(retry(flaky, sleep=lambda _: None), "ok")

    def test_clean_csv_trims_and_drops_blank_rows(self):
        rows = clean_csv("name, email\n Ada , ada@example.com \n,\n", ["name", "email"])
        self.assertEqual(rows, [{"name": "Ada", "email": "ada@example.com"}])

    def test_redact_and_safe_filename(self):
        self.assertNotIn("abc123", redact_secrets("token=abc123"))
        self.assertEqual(safe_filename("../my report?.csv"), "my_report_.csv")


if __name__ == "__main__":
    unittest.main()
