import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import workload


class AttachmentTest(unittest.TestCase):
    def setUp(self):
        self.deploy = {
            "metadata": {"namespace": "tenant-testy", "name": "testy-backend", "resourceVersion": "1"},
            "spec": {"template": {"metadata": {"labels": {"app": "testy"}}, "spec": {}}},
        }
        with patch.dict(
            os.environ, BAO_ADDR="https://bao.example", BAO_AUTH_MOUNT="apps", WORKLOAD_TLS_SECRET="ca"
        ):
            self.desired = workload.annotations(
                workload.account("tenant-testy", "testy-backend"), ["secret/data/testy/backend"], True
            )

    def test_existing_account_and_invalid_stamp(self):
        self.deploy["spec"]["template"]["spec"]["serviceAccountName"] = "database-reader"
        self.assertEqual(workload.plan(self.deploy, self.desired), (None, "ServiceAccountConflict"))
        self.deploy["metadata"]["annotations"] = {workload.TRACK: "{invalid"}
        self.assertEqual(workload.plan(self.deploy, None), (None, "AttachmentConflict"))

    def test_profile_and_binding_cannot_both_own_injection(self):
        template = self.deploy["spec"]["template"]
        template["metadata"]["annotations"] = {"vault.security.bank-vaults.io/injection-profile": "api"}
        self.assertEqual(workload.plan(self.deploy, self.desired), (None, "AttachmentConflict"))

    def test_other_metadata_is_not_claimed(self):
        self.deploy["spec"]["template"]["metadata"]["annotations"] = {"team": "reports"}
        change, conflict = workload.plan(self.deploy, self.desired)
        self.assertIsNone(conflict)
        self.assertNotIn("team", change["spec"]["template"]["metadata"]["annotations"])
        self.assertNotIn("containers", change["spec"]["template"]["spec"])
        self.assertEqual(change["metadata"]["resourceVersion"], "1")


if __name__ == "__main__":
    unittest.main()
