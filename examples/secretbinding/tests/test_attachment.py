"""Regression cases for three-way ownership of the Deployment template."""

from copy import deepcopy
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import workload


class AttachmentTest(unittest.TestCase):
    def setUp(self):
        self.uid = "binding-1"
        self.sa = "sb-w-example"
        self.deploy = {
            "metadata": {"name": "backend", "namespace": "tenant-demo", "resourceVersion": "3"},
            "spec": {
                "template": {
                    "metadata": {"labels": {"app": "demo"}},
                    "spec": {"containers": [{"name": "backend"}]},
                }
            },
        }
        with patch.dict(
            os.environ, BAO_ADDR="https://bao.example", BAO_AUTH_MOUNT="apps", WORKLOAD_TLS_SECRET="ca"
        ):
            self.desired = workload.annotations("reader", ["secret/data/demo/main"], True)

    def plan(self, deploy, desired):
        return workload.plan(deploy, self.uid, desired, self.sa)

    def attached(self):
        obj = deepcopy(self.deploy)
        change, conflict = self.plan(obj, self.desired)
        self.assertIsNone(conflict)
        self.assertNotIn("containers", change["spec"]["template"]["spec"])
        obj["metadata"].update(change["metadata"])
        template = obj["spec"]["template"]
        patch = change["spec"]["template"]
        template["metadata"]["labels"].update(patch["metadata"]["labels"])
        template["metadata"]["annotations"] = patch["metadata"]["annotations"]
        template["spec"].update(patch["spec"])
        return obj

    def test_existing_sa_or_injection_is_a_conflict(self):
        self.deploy["spec"]["template"]["spec"]["serviceAccountName"] = "database-reader"
        self.assertEqual(self.plan(self.deploy, self.desired), (None, "ServiceAccountConflict"))
        del self.deploy["spec"]["template"]["spec"]["serviceAccountName"]
        self.deploy["spec"]["template"]["metadata"]["annotations"] = {
            "vault.security.bank-vaults.io/injection-profile": "api"
        }
        self.assertEqual(self.plan(self.deploy, self.desired), (None, "AttachmentConflict"))

    def test_identical_and_unrelated_edits_are_noops(self):
        obj = self.attached()
        self.assertEqual(self.plan(obj, self.desired), (None, None))
        obj["spec"]["template"]["metadata"]["annotations"]["team"] = "api"
        self.assertEqual(self.plan(obj, self.desired), (None, None))
        changes, err = self.plan(obj, {**self.desired, workload.RELOAD: "false"})
        self.assertIsNone(err)
        self.assertNotIn("team", changes["spec"]["template"]["metadata"]["annotations"])

    def test_external_edits_return_no_patch(self):
        for field in ("annotation", "label", "account", "stamp"):
            with self.subTest(field=field):
                obj = self.attached()
                template = obj["spec"]["template"]
                if field == "annotation":
                    del template["metadata"]["annotations"][workload.RELOAD]
                if field == "label":
                    template["metadata"]["labels"]["vault-injection"] = "disabled"
                if field == "account":
                    template["spec"]["serviceAccountName"] = "default"
                if field == "stamp":
                    del obj["metadata"]["annotations"][workload.TRACK]
                self.assertEqual(
                    workload.plan(obj, self.uid, self.desired, self.sa, remembered=True),
                    (None, "AttachmentConflict"),
                )

    def test_missing_stamp_blocks_detach_and_revocation(self):
        obj = self.attached()
        del obj["metadata"]["annotations"][workload.TRACK]
        for field in ("account", "label", "annotations"):
            with self.subTest(field=field):
                dep = deepcopy(obj)
                template = dep["spec"]["template"]
                if field != "account":
                    template["spec"].pop("serviceAccountName")
                if field != "label":
                    template["metadata"]["labels"].pop("vault-injection")
                if field != "annotations":
                    template["metadata"].pop("annotations")
                self.assertEqual(
                    workload.plan(dep, self.uid, None, None, remembered=True),
                    (None, "AttachmentConflict"),
                )

    def test_detach_preserves_foreign_values(self):
        obj = self.attached()
        template = obj["spec"]["template"]
        template["metadata"]["labels"]["vault-injection"] = "disabled"
        template["metadata"]["annotations"][workload.RELOAD] = "false"
        template["spec"]["serviceAccountName"] = "different"
        patch, err = self.plan(obj, None)
        self.assertIsNone(err)
        removed = patch["spec"]["template"]
        self.assertNotIn("spec", removed)
        self.assertNotIn("labels", removed["metadata"])
        self.assertNotIn(workload.RELOAD, removed["metadata"]["annotations"])
        self.assertEqual(workload.plan(obj, "another-binding", None, None), (None, "AttachmentConflict"))
