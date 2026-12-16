"""Exercise binding lifecycle against an installed Helm release using synthetic data."""

import json
from pathlib import Path
import time

import yaml


def test(p, chart):
    ns = "tenant-testy"
    name = "testy-backend"
    p.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
    p.k("label", "namespace", ns, "vault.security.bank-vaults.io/project=testy", "--overwrite")
    p.rolebinding(ns)
    ca = json.loads(p.k("-n", "bank-vaults-system", "get", "cm", "secretbinding-ca", "-o", "json").stdout)
    p.apply(
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "vault-ca", "namespace": ns},
            "stringData": {"ca.crt": ca["data"]["ca.crt"]},
        }
    )
    p.apply(
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "testy-secrets", "namespace": ns},
            "stringData": {"ORIGINAL_FIELD": "present"},
        }
    )
    samples = Path(__file__).resolve().parents[1] / "samples"
    p.k("apply", "-f", str(samples / "platform-profile.yaml"))
    old_role = "auth/kubernetes-apps/role/sb-w-" + "0" * 24
    old_acl = "sb-p-" + "a" * 32
    fixture_policy = 'path "secret/data/sentinel" { capabilities = ["read"] }'
    for policy in (old_acl, "sb-reloader-read"):
        p.bao("policy", "write", policy, "-", data=fixture_policy)
    p.bao(
        "write",
        old_role,
        "bound_service_account_names=fixture",
        "bound_service_account_namespaces=tenant-testy",
        "token_policies=" + old_acl,
    )

    def platform_state():
        return (
            p.bao("policy", "read", "sb-reloader-read").stdout,
            p.bao("policy", "read", old_acl).stdout,
            json.loads(p.bao("read", "-format=json", old_role).stdout)["data"],
            json.loads(p.bao("read", "-format=json", "auth/kubernetes-apps/role/testy-reader").stdout)[
                "data"
            ],
        )

    initial_state = platform_state()
    p.bao("kv", "put", "secret/testy/backend", "BACKEND_PROBE=one")
    p.bao("kv", "put", "secret/testy/shared", "SHARED_PROBE=two")

    def record(path):
        return json.loads(p.bao("kv", "get", "-format=json", path).stdout)["data"]

    def existing_secret_version():
        return p.k(
            "-n",
            ns,
            "get",
            "secret/testy-secrets",
            "-o",
            "jsonpath={.metadata.uid}/{.metadata.resourceVersion}",
        ).stdout

    before_backend = record("secret/testy/backend")
    before_shared = record("secret/testy/shared")
    before_secret = existing_secret_version()
    values = {"revision": "one"}
    p.install("testy", chart, ns, values)

    def rollout(name):
        p.k("-n", ns, "rollout", "status", "deployment/" + name, "--timeout=150s")

    def ready_pod(component):
        pods = json.loads(
            p.k(
                "-n", ns, "get", "pods", "-l", "app.kubernetes.io/component=" + component, "-o", "json"
            ).stdout
        )
        return next(
            (
                pod
                for pod in pods["items"]
                if not pod["metadata"].get("deletionTimestamp")
                and any(
                    c["type"] == "Ready" and c["status"] == "True"
                    for c in pod["status"].get("conditions", [])
                )
            ),
            None,
        )

    def probe(expected):
        pod = ready_pod("backend")
        if not pod:
            return False
        code = """
import sys
from pathlib import Path
fields = Path("/proc/1/environ").read_bytes().split(bytes([0]))
expected = sys.argv[1]
assert b"ORIGINAL_FIELD=present" in fields
if expected:
    assert b"BACKEND_PROBE=one" in fields
    assert ("SHARED_PROBE=" + expected).encode() in fields
else:
    assert not any(field.startswith((b"BACKEND_PROBE=", b"SHARED_PROBE=")) for field in fields)
"""
        return (
            p.k(
                "-n",
                ns,
                "exec",
                pod["metadata"]["name"],
                "--",
                "python3",
                "-c",
                code,
                expected,
                check=False,
            ).returncode
            == 0
        )

    rollout(name)
    rollout("testy-celery")
    assert probe("")
    celery_uid = ready_pod("celery")["metadata"]["uid"]
    binding = yaml.safe_load((Path(__file__).resolve().parents[1] / "samples/backend.yaml").read_text())
    binding["spec"]["paths"].append("secret/other/api")
    p.apply(binding)
    p.k(
        "-n",
        ns,
        "wait",
        "--for=jsonpath={.status.conditions[0].reason}=AccessDenied",
        "secretbinding/" + name,
        "--timeout=90s",
    )
    assert probe("")
    binding["spec"]["paths"].pop()
    p.apply(binding)
    p.k("-n", ns, "wait", "--for=condition=Ready", "secretbinding/" + name, "--timeout=100s")
    p.wait(lambda: probe("two"))
    values["revision"] = "two"
    p.install("testy", chart, ns, values)
    rollout(name)
    assert probe("two")
    original = ready_pod("backend")["metadata"]["uid"]
    time.sleep(10)
    p.bao("kv", "put", "secret/testy/shared", "SHARED_PROBE=three")
    p.wait(lambda: probe("three") and ready_pod("backend")["metadata"]["uid"] != original)
    assert ready_pod("celery")["metadata"]["uid"] == celery_uid

    def deployment():
        return json.loads(p.k("-n", ns, "get", "deploy", name, "-o", "json").stdout)

    # The independent owner changes the template once. Reconciliation must add no further rollout.
    patch = {
        "spec": {
            "template": {
                "metadata": {
                    "annotations": {
                        "secrets-reloader.security.bank-vaults.io/reload-on-secret-change": None
                    }
                }
            }
        }
    }
    changed = json.loads(
        p.k("-n", ns, "patch", "deploy", name, "--type=merge", "-p", json.dumps(patch), "-o", "json").stdout
    )
    p.k(
        "-n",
        ns,
        "wait",
        "--for=jsonpath={.status.conditions[0].reason}=AttachmentConflict",
        "secretbinding/" + name,
        "--timeout=90s",
    )
    time.sleep(17)
    assert deployment()["metadata"]["generation"] == changed["metadata"]["generation"]
    assert platform_state() == initial_state
    # Simulate a chart dropping the ownership annotation before deletion.
    tracker = "vault.security.bank-vaults.io/attachment"
    stamp = deployment()["metadata"]["annotations"][tracker]
    p.k("-n", ns, "annotate", "deployment", name, tracker + "-")
    p.k("-n", ns, "delete", "secretbinding", name, "--wait=false")
    time.sleep(17)
    pending = json.loads(p.k("-n", ns, "get", "secretbinding", name, "-o", "json").stdout)
    assert pending["metadata"]["deletionTimestamp"]
    assert "vault.security.bank-vaults.io/detach" in pending["metadata"]["finalizers"]
    assert pending["status"]["conditions"][0]["reason"] == "AttachmentConflict"
    # Removing a Deployment annotation can itself increment generation.
    current = deployment()
    assert tracker not in current["metadata"].get("annotations", {})
    assert current["spec"] == changed["spec"]
    p.k("-n", ns, "annotate", "deployment", name, tracker + "=" + stamp)
    p.k("-n", ns, "wait", "--for=delete", "secretbinding/" + name, "--timeout=120s")
    p.wait(lambda: probe(""))
    dep = json.loads(p.k("-n", ns, "get", "deployment", name, "-o", "json").stdout)
    template = dep["spec"]["template"]
    assert template["spec"].get("serviceAccountName", "default") == "default"
    assert "vault-injection" not in template["metadata"]["labels"]
    assert not any(
        key.startswith("vault.security.banzaicloud.io/")
        for key in template["metadata"].get("annotations", {})
    )
    assert p.k(
        "auth",
        "can-i",
        "update",
        "deployment/" + name,
        "-n",
        ns,
        "--as=system:serviceaccount:bank-vaults-system:vault-secrets-reloader",
        check=False,
    ).returncode
    assert platform_state() == initial_state
    assert record("secret/testy/backend") == before_backend
    shared = record("secret/testy/shared")
    assert shared["metadata"]["version"] == before_shared["metadata"]["version"] + 1
    assert shared["data"] == {"SHARED_PROBE": "three"}
    assert existing_secret_version() == before_secret
    print(
        "Helm fixture: two KV records, Helm upgrade, selective rotation, detach and original envFrom.",
        flush=True,
    )
