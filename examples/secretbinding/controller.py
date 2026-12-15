"""Experimental SecretBinding reconciler. Run one active instance per isolated backend."""

import datetime
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, Request

import workload

API = "/apis/vault.security.bank-vaults.io/v1alpha1"
SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
AUD = os.environ["BAO_AUDIENCE"]
MOUNT = os.environ["BAO_AUTH_MOUNT"]
PROJECT_LABEL = "vault.security.bank-vaults.io/project"
RELOADER_POLICY = "sb-reloader-read"
IDENTITY = re.compile(r"sb-w-[0-9a-f]{24}")
POLICY = re.compile(r"sb-p-[0-9a-f]{32}")
RELATIVE = re.compile(r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    def __init__(self, address, ca):
        if not address.startswith("https://"):
            raise ValueError("API endpoint requires HTTPS")
        self.address = address.rstrip("/")
        self.headers = {}
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca)))

    def call(self, method, path, body=None, missing=False):
        headers = self.headers.copy()
        headers["Content-Type"] = "application/merge-patch+json" if method == "PATCH" else "application/json"
        data = None if body is None else json.dumps(body).encode()
        try:
            with self.opener.open(
                Request(self.address + path, data=data, headers=headers, method=method), timeout=10
            ) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except HTTPError as exc:
            if missing and exc.code == 404:
                return None
            raise


def clients():
    kube = Client("https://kubernetes.default.svc", str(SA / "ca.crt"))
    kube.headers["Authorization"] = "Bearer " + (SA / "token").read_text().strip()
    bao = Client(os.environ["BAO_ADDR"], os.environ["BAO_CACERT"])
    if namespace := os.environ.get("BAO_NAMESPACE"):
        bao.headers["X-Vault-Namespace"] = namespace
    response = bao.call(
        "POST",
        f"/v1/auth/{MOUNT}/login",
        {"role": "secretbinding-controller", "jwt": Path(os.environ["BAO_JWT_FILE"]).read_text().strip()},
    )
    bao.headers["X-Vault-Token"] = response["auth"]["client_token"]
    return kube, bao


def describe(binding, owners):
    meta, spec = binding["metadata"], binding["spec"]
    ns, name = meta["namespace"], meta["name"]
    project = owners.get(ns)
    if not project or ns != "tenant-" + project or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", project):
        return None
    if spec["workloadRef"] != {"kind": "Deployment", "name": name}:
        return None
    paths = spec["paths"]
    prefix = f"secret/{project}/"
    if not paths or any(not p.startswith(prefix) or not RELATIVE.fullmatch(p[len(prefix) :]) for p in paths):
        return None
    identity = workload.account(ns, name)
    policy = "sb-p-" + meta["uid"].replace("-", "")
    if not POLICY.fullmatch(policy):
        raise ValueError("Invalid binding UID")
    return identity, policy, ["secret/data/" + p.removeprefix("secret/") for p in paths]


def write_policy(bao, name, paths):
    rules = "\n".join(f'path "{p}" {{ capabilities = ["read"] }}' for p in sorted(paths))
    # Keep an empty watch set representable without matching any KV path.
    rules = rules or 'path "sys/secretbinding-empty" { capabilities = ["deny"] }'
    url = "/v1/sys/policies/acl/" + name
    current = bao.call("GET", url, missing=True)
    if current is None or current["data"]["policy"].strip() != rules:
        bao.call("PUT", url, {"policy": rules})


def ensure_account(kube, meta, name):
    url = f"/api/v1/namespaces/{meta['namespace']}/serviceaccounts"
    account = kube.call("GET", url + "/" + name, missing=True)
    owner = {
        "apiVersion": "vault.security.bank-vaults.io/v1alpha1",
        "kind": "SecretBinding",
        "name": meta["name"],
        "uid": meta["uid"],
        "controller": True,
    }
    if account is None:
        kube.call(
            "POST",
            url,
            {
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {"name": name, "ownerReferences": [owner]},
            },
        )
        return True
    return any(
        all(ref.get(k) == v for k, v in owner.items())
        for ref in account["metadata"].get("ownerReferences", [])
    )


def status(kube, binding, ready, reason):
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
    desired = {"observedGeneration": meta["generation"], "conditions": [condition]}
    if previous != desired:
        kube.call(
            "PATCH",
            f"{API}/namespaces/{meta['namespace']}/secretbindings/{meta['name']}/status",
            {"metadata": {"resourceVersion": meta["resourceVersion"]}, "status": desired},
        )


def sweep(bao, prefix, pattern, keep):
    response = bao.call("LIST", prefix, missing=True)
    for name in (response or {}).get("data", {}).get("keys", []):
        if pattern.fullmatch(name) and name not in keep:
            bao.call("DELETE", prefix + "/" + name)


def reconcile(kube, bao):
    owners = {
        n["metadata"]["name"]: n["metadata"].get("labels", {}).get(PROJECT_LABEL)
        for n in kube.call("GET", "/api/v1/namespaces")["items"]
    }
    bindings = kube.call("GET", API + "/secretbindings")["items"]
    approved, results = [], []
    attached = set()
    for binding in bindings:
        grant = describe(binding, owners)
        if grant is None or binding["metadata"].get("deletionTimestamp"):
            results.append((binding, False, "AccessDenied"))
            continue
        try:
            meta = binding["metadata"]
            target = workload.endpoint(meta["namespace"], meta["name"])
            deploy = kube.call("GET", target, missing=True)
            if deploy is None:
                results.append((binding, False, "WaitingForDeployment"))
                continue
            enabled = binding["spec"].get("reloadOnChange", False)
            patch, conflict = workload.plan(deploy, workload.annotations(grant[0], grant[2], enabled))
            if conflict:
                results.append((binding, False, conflict))
                continue
            owns_account = ensure_account(kube, binding["metadata"], grant[0])
            if owns_account and not workload.permission(kube, binding, grant[0], enabled):
                results.append((binding, False, "ReloaderPermissionConflict"))
                continue
        except HTTPError as exc:
            # Stop before sweeping if the Kubernetes snapshot is incomplete.
            if exc.code != 403:
                raise
            results.append((binding, False, "NamespacePermissionDenied"))
            continue
        if owns_account:
            approved.append((binding, *grant, patch))
            attached.add(target)
        else:
            results.append((binding, False, "ServiceAccountConflict"))

    roles_url = f"/v1/auth/{MOUNT}/role"
    sweep(bao, roles_url, IDENTITY, {a for _, a, _, _, _ in approved})
    sweep(bao, "/v1/sys/policies/acl", POLICY, {p for _, _, p, _, _ in approved})
    watched = set()
    for binding, identity, policy, paths, patch in approved:
        try:
            write_policy(bao, policy, paths)
            ns = binding["metadata"]["namespace"]
            desired = {
                "bound_service_account_names": [identity],
                "bound_service_account_namespaces": [ns],
                "audience": AUD,
                "token_policies": [policy],
                "token_no_default_policy": True,
                "token_ttl": 600,
                "token_max_ttl": 900,
            }
            url = roles_url + "/" + identity
            role = bao.call("GET", url, missing=True)
            if not role or any(role["data"].get(k) != v for k, v in desired.items()):
                bao.call("POST", url, desired)
            if patch:
                kube.call("PATCH", workload.endpoint(ns, binding["metadata"]["name"]), patch)
        except OSError:
            results.append((binding, False, "ApplyFailed"))
            continue
        if binding["spec"].get("reloadOnChange"):
            watched.update(paths)
        results.append((binding, True, "AccessConfigured"))
    for binding, ready, _ in results:
        if not ready:
            meta = binding["metadata"]
            try:
                workload.permission(kube, binding, workload.account(meta["namespace"], meta["name"]), False)
            except HTTPError as exc:
                if exc.code not in (403, 404, 409):
                    raise
    write_policy(bao, RELOADER_POLICY, watched)
    # Find attached Deployments even after their last binding was deleted.
    deployments = kube.call(
        "GET", "/apis/apps/v1/deployments?labelSelector=vault.security.bank-vaults.io%2Fattached%3Dtrue"
    )
    for deploy in deployments["items"]:
        meta = deploy["metadata"]
        target = workload.endpoint(meta["namespace"], meta["name"])
        if target not in attached:
            patch, _ = workload.plan(deploy, None)
            if patch:
                try:
                    kube.call("PATCH", target, patch)
                except HTTPError as exc:
                    if exc.code not in (403, 404, 409):
                        raise
    for binding, ready, reason in results:
        try:
            status(kube, binding, ready, reason)
        except HTTPError as exc:
            if exc.code not in (404, 409):
                raise


if __name__ == "__main__":
    while True:
        try:
            reconcile(*clients())
        except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
            print(
                "Reconciliation failed",
                type(exc).__name__,
                getattr(exc, "code", ""),
                file=sys.stderr,
                flush=True,
            )
        time.sleep(15)
