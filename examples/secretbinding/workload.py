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


def plan(deploy, uid, desired, account_name, remembered=False):
    """Three-way comparison against the last attachment, guarded by resourceVersion."""
    meta = deploy["metadata"]
    template = deploy["spec"]["template"]
    pod_meta = template["metadata"]
    ann = pod_meta.get("annotations", {})
    labels = pod_meta.get("labels", {})
    spec = template["spec"]
    sa = spec.get("serviceAccountName")
    stamp = meta.get("annotations", {}).get(TRACK)
    managed = {
        k: v
        for k, v in ann.items()
        if k.startswith((PREFIX, "secrets-webhook.security.bank-vaults.io/"))
        or k
        in (
            RELOAD,
            "vault.security.bank-vaults.io/injection-profile",
            "vault.security.bank-vaults.io/reload-on-change",
        )
    }
    previous = None
    if stamp is not None:
        try:
            previous = json.loads(stamp)
        except (ValueError, TypeError):
            return None, "AttachmentConflict"
        if (
            not isinstance(previous, dict)
            or set(previous) != {"uid", "account", "originalAccount", "annotations"}
            or previous.get("uid") != uid
            or previous.get("originalAccount") not in (None, "default")
            or not isinstance(previous.get("account"), str)
            or not previous["account"].startswith("sb-w-")
            or not isinstance(previous.get("annotations"), dict)
        ):
            return None, "AttachmentConflict"
    elif remembered and (
        desired is not None or managed or "vault-injection" in labels or (sa or "").startswith("sb-w-")
    ):
        # A clean template can be a retry after detach succeeded but finalization failed.
        # Without the ownership record we cannot safely release any remaining fields.
        return None, "AttachmentConflict"
    patch_meta = {"resourceVersion": meta["resourceVersion"]}
    if desired is None:
        if not previous:
            return None, None
        # Release only fields that still have our recorded value.
        remove = {k: None for k, v in managed.items() if previous["annotations"].get(k) == v}
        pod = {"metadata": {"annotations": remove}}
        if labels.get("vault-injection") == "enabled":
            pod["metadata"]["labels"] = {"vault-injection": None}
        if sa == previous["account"]:
            pod["spec"] = {"serviceAccountName": previous["originalAccount"], "serviceAccount": None}
        patch_meta["annotations"] = {TRACK: None}
        return {"metadata": patch_meta, "spec": {"template": pod}}, None
    if spec.get("automountServiceAccountToken") is False:
        return None, "ServiceAccountConflict"
    if previous:
        if (
            sa != previous["account"]
            or managed != previous["annotations"]
            or labels.get("vault-injection") != "enabled"
        ):
            return None, "AttachmentConflict"
        if managed == desired and sa == account_name:
            return None, None
    else:
        if sa not in (None, "default"):
            return None, "ServiceAccountConflict"
        if managed or "vault-injection" in labels or OWNER in meta.get("labels", {}):
            return None, "AttachmentConflict"
    record = {
        "uid": uid,
        "account": account_name,
        "annotations": desired,
        "originalAccount": previous["originalAccount"] if previous else sa,
    }
    patch_meta["annotations"] = {TRACK: json.dumps(record, sort_keys=True)}
    changes = {**{k: None for k in managed if k not in desired}, **desired}
    return {
        "metadata": patch_meta,
        "spec": {
            "template": {
                "metadata": {"labels": {"vault-injection": "enabled"}, "annotations": changes},
                "spec": {"serviceAccountName": account_name},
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
    subjects = [
        {"kind": "ServiceAccount", "name": "vault-secrets-reloader", "namespace": "bank-vaults-system"}
    ]
    items = [
        ("roles", "Role", {"rules": rules}),
        ("rolebindings", "RoleBinding", {"roleRef": role, "subjects": subjects}),
    ]
    for plural, kind, fields in items if enabled else reversed(items):
        base = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/{plural}"
        obj = kube.call("GET", base + "/" + identity, missing=True)
        if obj:
            if not any(
                all(r.get(k) == v for k, v in ref.items())
                for r in obj["metadata"].get("ownerReferences", [])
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
