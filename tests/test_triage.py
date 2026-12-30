import datetime
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import triage

TODAY = datetime.date(2027, 2, 1)
CVE = {"source": "image", "id": "CVE-2021-44228", "resource": "log4j-core", "severity": "CRITICAL", "fix": "Upgrade"}
EXCEPTION = {"id": "CVE-2021-44228", "reason": "r", "owner": "o", "expires": "2027-03-01"}


def run(exceptions=(), exposed=True, kev=("CVE-2021-44228",)):
    return triage.triage([CVE], {"image_internet_facing": exposed}, list(exceptions), set(kev), {}, TODAY)


class TriageTests(unittest.TestCase):
    def test_exploited_and_exposed_is_p1(self):
        self.assertEqual(run()[0][0]["priority"], "P1")

    def test_exploited_but_internal_is_p2(self):
        self.assertEqual(run(exposed=False)[0][0]["priority"], "P2")

    def test_critical_without_exploitation_is_p3(self):
        self.assertEqual(run(kev=())[0][0]["priority"], "P3")

    def test_active_exception_hides_finding(self):
        open_items, accepted = run([EXCEPTION])
        self.assertEqual((len(open_items), len(accepted)), (0, 1))

    def test_expired_exception_brings_it_back(self):
        open_items, _ = run([dict(EXCEPTION, expires="2027-01-31")])
        self.assertIn("EXPIRED", open_items[0]["reason"])

    def test_prowler_rows_are_deduplicated_and_passes_ignored(self):
        header = "CHECK_ID;STATUS;SEVERITY;RESOURCE_UID;RESOURCE_NAME;REGION;MUTED"
        bad = "s3_bucket_public_access;FAIL;critical;arn:a;a;ca-central-1;False"
        good = "iam_root_mfa_enabled;PASS;critical;arn:r;r;ca-central-1;False"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan.csv"
            path.write_text("\n".join([header, bad, bad, good]), encoding="utf-8")
            self.assertEqual(len(triage.read_prowler(path)), 1)

    def test_account_ids_are_removed(self):
        self.assertNotIn("123456789012", triage.redact("arn:aws:iam::123456789012:root"))


if __name__ == "__main__":
    unittest.main()
