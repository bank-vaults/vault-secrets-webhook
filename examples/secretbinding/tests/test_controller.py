"""Exercise platform grants and the controller's read-only reconciliation paths."""

from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import controller


class ControllerTest(unittest.TestCase):
    def setUp(self):
        self.binding = {
            "apiVersion": "vault.security.bank-vaults.io/v1alpha1",
            "metadata": {
                "namespace": "tenant-demo",
                "name": "backend",
                "uid": "1",
                "generation": 2,
                "resourceVersion": "9",
            },
            "spec": {
                "workloadRef": {"kind": "Deployment", "name": "backend"},
                "paths": ["secret/demo/api"],
            },
        }
        self.profile = {
            "metadata": {},
            "spec": {"serviceAccountName": "sb-w-api", "role": "reader", "paths": ["secret/data/demo/api"]},
        }

    def test_platform_approves_paths_and_reload(self):
        check = controller.approved_paths
        self.assertEqual(check(self.binding, "demo", self.profile), ["secret/data/demo/api"])
        for project, profile in [(None, self.profile), ("other", self.profile), ("demo", None)]:
            self.assertIsNone(check(self.binding, project, profile))
        self.binding["spec"]["paths"] = ["secret/demo/sibling"]
        self.assertIsNone(check(self.binding, "demo", self.profile))
        self.binding["spec"].update(paths=["secret/demo/api"], reloadOnChange=True)
        self.assertIsNone(check(self.binding, "demo", self.profile))
        self.profile["spec"]["allowReload"] = True
        self.assertIsNotNone(check(self.binding, "demo", self.profile))

    def test_empty_cluster_has_zero_writes(self):
        kube = Mock()
        kube.call.return_value = {"items": []}
        controller.reconcile(kube)
        self.assertEqual([c.args[0] for c in kube.call.call_args_list], ["GET", "GET"])

    def test_steady_state_has_zero_writes(self):
        kube = Mock()
        self.binding["metadata"]["finalizers"] = [controller.FINALIZER]
        dep = {"metadata": {"uid": "d"}}
        self.binding["status"] = {
            "observedGeneration": 2,
            "attachedDeploymentUID": "d",
            "conditions": [
                {
                    "type": "Ready",
                    "status": "True",
                    "reason": "AccessConfigured",
                    "message": "AccessConfigured",
                    "lastTransitionTime": "2026-01-01T00:00:00Z",
                }
            ],
        }
        kube.call.side_effect = [dep, self.profile, {"metadata": {}}, None, None]
        with patch("workload.annotations", return_value={}), patch(
            "workload.plan", return_value=(None, None)
        ):
            controller.reconcile_binding(kube, self.binding, "demo")
        self.assertTrue(all(c.args[0] == "GET" for c in kube.call.call_args_list))
