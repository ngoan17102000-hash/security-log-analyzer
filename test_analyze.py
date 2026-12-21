import io
import unittest
from analyze import analyze


class Triage(unittest.TestCase):
    def test_fixture(self):
        with open("sample.csv") as stream:
            report = analyze(stream)
        self.assertEqual(report["valid"], 5)
        self.assertEqual(len(report["findings"]), 1)
        self.assertTrue(report["findings"][0]["new_source"])

    def test_order_time_zones_expiry_account_and_reset(self):
        stream = io.StringIO("""time,account,ip,result
2026-01-01T01:05:00+01:00,a,::1,success
2026-01-01T00:00:00Z,a,::1,failure
2026-01-01T00:00:00Z,b,::1,failure
2026-01-01T00:05:01Z,b,::1,success
2026-01-01T00:05:02Z,a,::1,success
bad,a,::1,failure
""")
        report = analyze(stream, threshold=1)
        self.assertEqual(report["rejected_lines"], [7])
        self.assertEqual([f["new_source"] for f in report["findings"]], [False])

    def test_invalid_schema(self):
        with self.assertRaises(ValueError):
            analyze(io.StringIO("user,password"))
