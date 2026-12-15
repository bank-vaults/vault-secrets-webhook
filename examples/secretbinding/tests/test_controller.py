"""Check the project boundary and incomplete Kubernetes snapshots."""

import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with patch.dict(os.environ, BAO_AUDIENCE="test", BAO_AUTH_MOUNT="test"):
    import controller


def binding():
    return {
        "metadata": {"namespace": "tenant-reports", "name": "reports-api", "uid": "abcd1234" * 4},
        "spec": {"workloadRef": {"kind": "Deployment", "name": "reports-api"}, "paths": ["secret/reports/api"]},
    }


class ControllerTest(unittest.TestCase):
    def test_namespace_owns_prefix(self):
        obj = binding()
        for owner in (None, "other", "*"):
            self.assertIsNone(controller.describe(obj, {"tenant-reports": owner}))
        for invalid in ("api", "secret/other/key", "secret/reports/../other", "secret/data/other/key", "*"):
            obj["spec"]["paths"] = [invalid]
            self.assertIsNone(controller.describe(obj, {"tenant-reports": "reports"}))

    def test_new_binding_gets_new_policy(self):
        obj = binding()
        previous = controller.describe(obj, {"tenant-reports": "reports"})
        obj["metadata"]["uid"] = "1234abcd" * 4
        current = controller.describe(obj, {"tenant-reports": "reports"})
        self.assertEqual(previous[0], current[0])
        self.assertNotEqual(previous[1], current[1])
        self.assertEqual(current[2], ["secret/data/reports/api"])

    def test_incomplete_snapshot_preserves_backend(self):
        kube, bao = Mock(), Mock()
        kube.call.side_effect = [
            {
                "items": [
                    {"metadata": {"name": "tenant-reports", "labels": {controller.PROJECT_LABEL: "reports"}}}
                ]
            },
            {"items": [binding()]},
            TimeoutError(),
        ]
        with self.assertRaises(TimeoutError):
            controller.reconcile(kube, bao)
        bao.call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
