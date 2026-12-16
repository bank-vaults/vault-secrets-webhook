"""Experimental SecretBinding reconciler. Run one active instance per cluster."""

import datetime
from http.client import HTTPException
import json
from pathlib import Path
import ssl
import sys
import time
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, Request

import workload

API = "/apis/vault.security.bank-vaults.io/v1alpha1"
SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
PROJECT_LABEL = "vault.security.bank-vaults.io/project"
FINALIZER = "vault.security.bank-vaults.io/detach"
API_ERRORS = (OSError, HTTPException, ValueError)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    def __init__(self, address, ca):
        if not address.startswith("https://"):
            raise ValueError("API endpoint requires HTTPS")
        self.address = address.rstrip("/")
        self.headers = {}
        self.opener = build_opener(
            NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca))
        )

    def call(self, method, path, body=None, missing=False):
        headers = self.headers.copy()
        headers["Content-Type"] = (
            "application/merge-patch+json" if method == "PATCH" else "application/json"
        )
        data = None if body is None else json.dumps(body).encode()
        try:
            with self.opener.open(
                Request(self.address + path, data=data, headers=headers, method=method), timeout=10
            ) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except HTTPError as exc:
            exc.close()
            if missing and exc.code == 404:
                return None
            raise


def kubernetes():
    kube = Client("https://kubernetes.default.svc", str(SA / "ca.crt"))
    kube.headers["Authorization"] = "Bearer " + (SA / "token").read_text().strip()
    return kube


def approved_paths(binding, project, profile):
    ns = binding["metadata"]["namespace"]
    if (
        not project
        or ns != "tenant-" + project
        or not profile
        or profile["metadata"].get("deletionTimestamp")
    ):
        return None
    spec = binding["spec"]
    grant = profile["spec"]
    if not grant["serviceAccountName"].startswith("sb-w-"):
        return None
    if spec.get("reloadOnChange") and not grant.get("allowReload"):
        return None
    paths = spec["paths"]
    if any(not p.startswith(f"secret/{project}/") for p in paths):
        return None
    api_paths = ["secret/data/" + p.removeprefix("secret/") for p in paths]
    return api_paths if set(api_paths).issubset(grant["paths"]) else None


def status(kube, binding, ready, reason, target_uid):
    meta = binding["metadata"]
    previous = binding.get("status", {})
    old = next((c for c in previous.get("conditions", []) if c["type"] == "Ready"), {})
    state = "True" if ready else "False"
    stamp = old.get("lastTransitionTime") if old.get("status") == state else None
    condition = dict(
        type="Ready",
        status=state,
        reason=reason,
        message=reason,
        lastTransitionTime=stamp or datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )
    conditions = [entry for entry in previous.get("conditions", []) if entry["type"] != "Ready"]
    desired = {"observedGeneration": meta["generation"], "conditions": [*conditions, condition]}
    if target_uid:
        desired["attachedDeploymentUID"] = target_uid
    if previous != desired:
        if not target_uid and "attachedDeploymentUID" in previous:
            desired["attachedDeploymentUID"] = None
        kube.call(
            "PATCH",
            f"{API}/namespaces/{meta['namespace']}/secretbindings/{meta['name']}/status",
            {"metadata": {"resourceVersion": meta["resourceVersion"]}, "status": desired},
        )


def set_finalizer(kube, binding, finalizers):
    meta = binding["metadata"]
    kube.call(
        "PATCH",
        f"{API}/namespaces/{meta['namespace']}/secretbindings/{meta['name']}",
        {"metadata": {"resourceVersion": meta["resourceVersion"], "finalizers": finalizers}},
    )


def reconcile_binding(kube, binding, project):
    meta = binding["metadata"]
    ns, name, uid = meta["namespace"], meta["name"], meta["uid"]
    finalizers = meta.get("finalizers", [])
    deleting = bool(meta.get("deletionTimestamp"))
    if deleting and FINALIZER not in finalizers:
        return
    endpoint = workload.endpoint(ns, name)
    deploy = kube.call("GET", endpoint, missing=True)
    remembered = binding.get("status", {}).get("attachedDeploymentUID")
    reason = "WaitingForDeployment"
    patch = None
    attach = False
    enabled = binding["spec"].get("reloadOnChange", False)
    if deploy:
        target_uid = deploy["metadata"]["uid"]
        profile = None
        account = None
        if not deleting and project:
            profile = kube.call("GET", f"{API}/namespaces/{ns}/vaultinjectionprofiles/{name}", missing=True)
        paths = approved_paths(binding, project, profile)
        desired = None
        reason = "AccessDenied"
        if paths:
            grant = profile["spec"]
            account = grant["serviceAccountName"]
            sa = kube.call("GET", f"/api/v1/namespaces/{ns}/serviceaccounts/{account}", missing=True)
            if sa and not sa["metadata"].get("deletionTimestamp"):
                desired = workload.annotations(grant["role"], paths, enabled)
                attach = True
            else:
                reason = "WaitingForServiceAccount"
        # A Deployment patch can succeed just before the first status write fails.
        unconfirmed_detach = not attach and not remembered and FINALIZER in finalizers
        patch, conflict = workload.plan(
            deploy, uid, desired, account, remembered == target_uid or unconfirmed_detach
        )
        if conflict:
            if FINALIZER in finalizers:
                workload.permission(kube, binding, workload.account(ns, name), False)
            status(kube, binding, False, conflict, remembered)
            return
    if attach and FINALIZER not in finalizers:
        set_finalizer(kube, binding, [*finalizers, FINALIZER])
        return
    if FINALIZER in finalizers and not workload.permission(
        kube, binding, workload.account(ns, name), attach and enabled
    ):
        # Foreign RBAC cannot block safe detachment; its owner controls its lifetime.
        if attach:
            status(kube, binding, False, "ReloaderPermissionConflict", remembered)
            return
    if patch:
        kube.call("PATCH", endpoint, patch)
    if deleting:
        set_finalizer(kube, binding, [f for f in finalizers if f != FINALIZER])
    else:
        status(
            kube,
            binding,
            attach,
            "AccessConfigured" if attach else reason,
            deploy["metadata"]["uid"] if attach else None,
        )


def reconcile(kube):
    owners = {
        n["metadata"]["name"]: n["metadata"].get("labels", {}).get(PROJECT_LABEL)
        for n in kube.call("GET", "/api/v1/namespaces")["items"]
    }
    for binding in kube.call("GET", API + "/secretbindings")["items"]:
        try:
            reconcile_binding(kube, binding, owners.get(binding["metadata"]["namespace"]))
        except API_ERRORS as exc:
            code = getattr(exc, "code", None)
            if code in (404, 409):
                continue
            meta = binding["metadata"]
            reason = "NamespacePermissionDenied" if code == 403 else "ReconcileFailed"
            print(meta["namespace"], meta["name"], reason, type(exc).__name__, code, file=sys.stderr)
            try:
                status(
                    kube,
                    binding,
                    False,
                    reason,
                    binding.get("status", {}).get("attachedDeploymentUID"),
                )
            except API_ERRORS as status_error:
                # Status writes can fail for the same reason as the initial request.
                print(
                    meta["namespace"],
                    meta["name"],
                    "StatusUpdateFailed",
                    type(status_error).__name__,
                    file=sys.stderr,
                )


if __name__ == "__main__":
    while True:
        try:
            reconcile(kubernetes())
        except API_ERRORS as exc:
            print(
                "Reconciliation failed",
                type(exc).__name__,
                getattr(exc, "code", ""),
                file=sys.stderr,
                flush=True,
            )
        time.sleep(15)
