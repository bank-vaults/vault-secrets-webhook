"""Attach to an existing Deployment and track the fields the controller owns."""

import hashlib
import json
import os

PREFIX = "vault.security.banzaicloud.io/"
TRACK = "vault.security.bank-vaults.io/attachment"
OWNER = "vault.security.bank-vaults.io/attached"
RELOAD = "secrets-reloader.security.bank-vaults.io/reload-on-secret-change"


def account(ns, name):
    return "sb-w-" + hashlib.sha256(f"{ns}/{name}".encode()).hexdigest()[:24]


def annotations(identity, paths, reload):
    settings = {
        "vault-addr": os.environ["BAO_ADDR"],
        "vault-auth-method": "kubernetes",
        "vault-path": os.environ["BAO_AUTH_MOUNT"],
        "vault-role": identity,
        "vault-skip-verify": "false",
        "vault-env-from-path": ",".join(paths),
        "vault-tls-secret": os.environ["WORKLOAD_TLS_SECRET"],
    }
    if os.environ.get("BAO_NAMESPACE"):
        settings["vault-namespace"] = os.environ["BAO_NAMESPACE"]
    return {**{PREFIX + k: v for k, v in settings.items()}, RELOAD: str(reload).lower()}


def plan(deploy, desired):
    """Return a narrow merge patch or a conflict without claiming Helm's fields."""
    meta = deploy["metadata"]
    template = deploy["spec"]["template"]
    spec = template["spec"]
    tm = template["metadata"]
    labels = tm.get("labels", {})
    ann = tm.get("annotations", {})
    identity = account(meta["namespace"], meta["name"])
    sa = spec.get("serviceAccountName")
    stamp = meta.get("annotations", {}).get(TRACK)
    try:
        previous = json.loads(stamp) if stamp is not None else {}
    except (ValueError, TypeError):
        return None, "AttachmentConflict"
    if not isinstance(previous, dict) or (stamp is not None and not previous):
        return None, "AttachmentConflict"
    if previous and set(previous) != {"annotations", "sa"}:
        return None, "AttachmentConflict"
    old = previous.get("annotations", {})
    allowed = {
        PREFIX + k
        for k in (
            "vault-addr",
            "vault-auth-method",
            "vault-path",
            "vault-role",
            "vault-skip-verify",
            "vault-env-from-path",
            "vault-tls-secret",
            "vault-namespace",
        )
    } | {RELOAD}
    if (
        not isinstance(old, dict)
        or not all(isinstance(v, str) for v in old.values())
        or set(old) - allowed
        or previous.get("sa") not in (None, "default")
    ):
        return None, "AttachmentConflict"

    if desired is not None and any(
        key in ann for key in (
            "vault.security.bank-vaults.io/injection-profile",
            "vault.security.bank-vaults.io/reload-on-change",
        )
    ):
        return None, "AttachmentConflict"
    if desired is None:
        if not previous:
            return None, None
        change = {k: None for k, v in old.items() if ann.get(k) == v}
        pod = {"metadata": {"annotations": change}}
        if labels.get("vault-injection") == "enabled":
            pod["metadata"]["labels"] = {"vault-injection": None}
        if sa == identity:
            pod["spec"] = {"serviceAccountName": previous["sa"], "serviceAccount": None}
        return {
            "metadata": {
                "resourceVersion": meta["resourceVersion"],
                "labels": {OWNER: None},
                "annotations": {TRACK: None},
            },
            "spec": {"template": pod},
        }, None

    # A chart may preconfigure all injection fields for first-start admission.
    if (
        not previous
        and sa == identity
        and labels.get("vault-injection") == "enabled"
        and {k: v for k, v in ann.items() if k.startswith(PREFIX) or k == RELOAD} == desired
    ):
        return None, None
    if (
        sa not in (None, "default", identity if previous else None)
        or spec.get("automountServiceAccountToken") is False
    ):
        return None, "ServiceAccountConflict"
    if not previous and (
        "vault-injection" in labels or any(k.startswith(PREFIX) or k == RELOAD for k in ann)
    ):
        return None, "AttachmentConflict"
    if any(v != desired.get(k) and v != old.get(k) for k, v in ann.items() if k in allowed):
        return None, "AttachmentConflict"
    record = json.dumps(
        {"annotations": desired, "sa": previous.get("sa") if previous else sa}, sort_keys=True
    )
    if (
        sa == identity
        and labels.get("vault-injection") == "enabled"
        and record == stamp
        and meta.get("labels", {}).get(OWNER) == "true"
        and all(ann.get(k) == v for k, v in desired.items())
    ):
        return None, None
    diff = {**{k: None for k in old if k not in desired}, **desired}
    return {
        "metadata": {
            "resourceVersion": meta["resourceVersion"],
            "labels": {OWNER: "true"},
            "annotations": {TRACK: record},
        },
        "spec": {
            "template": {
                "metadata": {"labels": {"vault-injection": "enabled"}, "annotations": diff},
                "spec": {"serviceAccountName": identity},
            }
        },
    }, None


def permission(kube, binding, identity, enabled):
    meta = binding["metadata"]
    ns = meta["namespace"]
    ref = {
        "apiVersion": binding["apiVersion"],
        "kind": "SecretBinding",
        "name": meta["name"],
        "uid": meta["uid"],
        "controller": True,
    }
    role = {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": identity}
    rules = [
        {
            "apiGroups": ["apps"],
            "resources": ["deployments"],
            "verbs": ["update"],
            "resourceNames": [meta["name"]],
        }
    ]
    subjects = [{"kind": "ServiceAccount", "name": "vault-secrets-reloader", "namespace": "bank-vaults-system"}]
    items = [
        ("roles", "Role", {"rules": rules}),
        ("rolebindings", "RoleBinding", {"roleRef": role, "subjects": subjects}),
    ]
    for plural, kind, fields in items if enabled else reversed(items):
        base = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/{plural}"
        obj = kube.call("GET", base + "/" + identity, missing=True)
        if obj:
            if not any(
                all(r.get(k) == v for k, v in ref.items()) for r in obj["metadata"].get("ownerReferences", [])
            ):
                return False
            if not enabled:
                kube.call(
                    "DELETE",
                    base + "/" + identity,
                    {
                        "preconditions": {
                            "uid": obj["metadata"]["uid"],
                            "resourceVersion": obj["metadata"]["resourceVersion"],
                        }
                    },
                )
            elif any(obj.get(k) != v for k, v in fields.items()):
                return False
        elif enabled:
            kube.call(
                "POST",
                base,
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": kind,
                    "metadata": {"name": identity, "ownerReferences": [ref]},
                    **fields,
                },
            )
    return True


def endpoint(ns, name):
    return f"/apis/apps/v1/namespaces/{ns}/deployments/{name}"
