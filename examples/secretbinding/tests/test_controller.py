"""Exercise platform grants and the controller's read-only reconciliation paths."""

from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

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

    def test_missing_stamp_blocks_finalization_until_template_is_clean(self):
        dep = {
            "metadata": {"uid": "d", "resourceVersion": "5"},
            "spec": {"template": {"metadata": {}, "spec": {"serviceAccountName": "sb-w-api"}}},
        }
        self.binding["metadata"].update(finalizers=[controller.FINALIZER], deletionTimestamp="now")
        self.binding["status"] = {"attachedDeploymentUID": "d"}
        kube = Mock()
        kube.call.side_effect = [dep, None, None, None]
        controller.reconcile_binding(kube, self.binding, "demo")
        writes = [c.args for c in kube.call.call_args_list if c.args[0] != "GET"]
        self.assertEqual(len(writes), 1)
        self.assertTrue(writes[0][1].endswith("/status"))
        status = writes[0][2]["status"]
        self.assertEqual(status["conditions"][0]["reason"], "AttachmentConflict")
        self.assertEqual(status["attachedDeploymentUID"], "d")

        # Also covers a retry after the Deployment patch succeeded but finalization failed.
        dep["spec"]["template"]["spec"].clear()
        kube = Mock()
        kube.call.side_effect = [dep, None, None, None]
        controller.reconcile_binding(kube, self.binding, "demo")
        self.assertEqual(kube.call.call_args.args[2]["metadata"]["finalizers"], [])

    def test_detach_after_failed_status_write_leaves_replacement_deployment_alone(self):
        dep = {
            "metadata": {"uid": "new", "resourceVersion": "5"},
            "spec": {"template": {"metadata": {}, "spec": {"serviceAccountName": "sb-w-api"}}},
        }
        self.binding["metadata"].update(finalizers=[controller.FINALIZER], deletionTimestamp="now")
        # Without a status UID, the finalizer is the last sign of a possible attachment.
        kube = Mock()
        kube.call.side_effect = [dep, None, None, None]
        controller.reconcile_binding(kube, self.binding, "demo")
        status = kube.call.call_args.args[2]["status"]
        self.assertEqual(status["conditions"][0]["reason"], "AttachmentConflict")

        # A known different UID proves the original Deployment has gone away.
        self.binding["status"] = {"attachedDeploymentUID": "old"}
        kube = Mock()
        kube.call.side_effect = [dep, None, None, None]
        controller.reconcile_binding(kube, self.binding, "demo")
        writes = [c.args for c in kube.call.call_args_list if c.args[0] != "GET"]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][2]["metadata"]["finalizers"], [])

    def test_one_failed_binding_does_not_block_the_next(self):
        other = {"metadata": {"name": "worker", "namespace": "tenant-demo"}}
        for error, reason in [(422, "ReconcileFailed"), (403, "NamespacePermissionDenied")]:
            with self.subTest(error=error):
                kube = Mock()
                kube.call.side_effect = [
                    {"items": []},
                    {"items": [self.binding, other]},
                    TimeoutError() if error == 403 else None,
                ]
                with patch.object(controller, "reconcile_binding") as reconcile, patch("sys.stderr"):
                    failure = HTTPError("test", error, "", {}, None)
                    self.addCleanup(failure.close)
                    reconcile.side_effect = [failure, None]
                    controller.reconcile(kube)
                self.assertEqual(reconcile.call_args_list[1].args[1], other)
                condition = kube.call.call_args.args[2]["status"]["conditions"][0]
                self.assertEqual(condition["reason"], reason)
                self.assertEqual(condition["status"], "False")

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
