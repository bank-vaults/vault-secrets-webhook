"""Run the synthetic smoke test on a fresh, disposable Minikube profile."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import yaml

BASE = Path(__file__).resolve().parents[1]
CONTEXT, WEBHOOK_CHART, RELOADER_CHART = sys.argv[1:]
if not CONTEXT.startswith("sb-pilot-") or not os.environ.get("KUBECONFIG"):
    sys.exit("Specify a dedicated kubeconfig and a new sb-pilot-* Minikube profile")


def run(argv, data=None, check=True):
    return subprocess.run(argv, input=data, capture_output=True, text=True, check=check)


def k(*args, **kwargs):
    return run(["kubectl", "--context", CONTEXT, *args], **kwargs)


def apply(obj):
    k("apply", "-f", "-", data=yaml.safe_dump(obj))


def wait(check, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(2)
    raise RuntimeError("Timed out waiting for " + check.__name__)


def install(name, chart, namespace, values):
    run(
        [
            "helm",
            "--kube-context",
            CONTEXT,
            "upgrade",
            "--install",
            name,
            chart,
            "-n",
            namespace,
            "-f",
            "-",
        ],
        data=yaml.safe_dump(values),
    )


def bao(*args, data=None, check=True):
    return k(
        "-n",
        "bank-vaults-system",
        "exec",
        "-i",
        "bao",
        "--",
        "sh",
        "-ec",
        'export BAO_ADDR=http://127.0.0.1:18200 BAO_TOKEN="$(cat /tmp/admin)"; exec bao "$@"',
        "sh",
        *args,
        data=data,
        check=check,
    )


def rolebinding(ns):
    apply(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "secretbinding-accounts", "namespace": ns},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "secretbinding-accounts",
            },
            "subjects": [
                {
                    "kind": "ServiceAccount",
                    "namespace": "bank-vaults-system",
                    "name": "secretbinding-controller",
                }
            ],
        }
    )


def setup():
    node = json.loads(k("get", "node", "-o", "json").stdout)["items"][0]
    assert node["metadata"]["labels"]["minikube.k8s.io/name"] == CONTEXT
    for ns in ("bank-vaults-system", "tenant-reports", "tenant-other"):
        k("create", "namespace", ns)
    k("label", "namespace", "tenant-reports", "vault.security.bank-vaults.io/project=reports")
    k("create", "sa", "bao", "-n", "bank-vaults-system")
    k(
        "create",
        "clusterrolebinding",
        "bao-review",
        "--clusterrole=system:auth-delegator",
        "--serviceaccount=bank-vaults-system:bao",
    )
    with tempfile.TemporaryDirectory() as td:
        cert, key = str(Path(td) / "tls.crt"), str(Path(td) / "tls.key")
        run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key,
                "-out",
                cert,
                "-days",
                "1",
                "-subj",
                "/CN=bao.bank-vaults-system.svc",
                "-addext",
                "subjectAltName=DNS:bao.bank-vaults-system.svc",
            ]
        )
        k("create", "secret", "tls", "bao-tls", "--cert", cert, "--key", key, "-n", "bank-vaults-system")
        k(
            "create",
            "configmap",
            "secretbinding-ca",
            "--from-file=ca.crt=" + cert,
            "-n",
            "bank-vaults-system",
        )
        k("create", "secret", "generic", "vault-ca", "--from-file=ca.crt=" + cert, "-n", "tenant-reports")
    listener = (
        'listener "tcp" { address="0.0.0.0:8200" tls_cert_file="/tls/tls.crt" tls_key_file="/tls/tls.key" }'
    )
    apply(
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "listener", "namespace": "bank-vaults-system"},
            "data": {"listener.hcl": listener},
        }
    )
    apply(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "bao", "namespace": "bank-vaults-system", "labels": {"app": "bao"}},
            "spec": {
                "serviceAccountName": "bao",
                "containers": [
                    {
                        "name": "bao",
                        "image": "quay.io/openbao/openbao:2.7.2",
                        "imagePullPolicy": "IfNotPresent",
                        "command": [
                            "sh",
                            "-ec",
                            "umask 077; cat /proc/sys/kernel/random/uuid > /tmp/admin; "
                            'export BAO_DEV_ROOT_TOKEN_ID="$(cat /tmp/admin)"; exec bao server -dev '
                            "-dev-listen-address=127.0.0.1:18200 -config=/config/listener.hcl >/tmp/server.log 2>&1",
                        ],
                        "volumeMounts": [
                            {"name": "tls", "mountPath": "/tls"},
                            {"name": "config", "mountPath": "/config"},
                        ],
                    }
                ],
                "volumes": [
                    {"name": "tls", "secret": {"secretName": "bao-tls"}},
                    {"name": "config", "configMap": {"name": "listener"}},
                ],
            },
        }
    )
    k("-n", "bank-vaults-system", "expose", "pod", "bao", "--port=8200")
    wait(lambda: bao("status", check=False).returncode == 0)
    bao("auth", "enable", "-path=kubernetes-apps", "kubernetes")
    bao("write", "auth/kubernetes-apps/config", "kubernetes_host=https://kubernetes.default.svc")
    rules = "\n".join(
        f'path "secret/data/testy/{record}" {{ capabilities = ["read"] }}'
        for record in ("backend", "shared")
    )
    bao("policy", "write", "testy-read", "-", data=rules)
    bao(
        "write",
        "auth/kubernetes-apps/role/testy-reader",
        "bound_service_account_names=sb-w-testy-backend",
        "bound_service_account_namespaces=tenant-testy",
        "audience=https://kubernetes.default.svc.cluster.local",
        "token_policies=testy-read",
    )
    k("apply", "-f", str(BASE.parents[1] / "deploy/crds/vaultinjectionprofiles.yaml"))
    bao(
        "write",
        "auth/kubernetes-apps/role/apps-reloader",
        "bound_service_account_names=vault-secrets-reloader",
        "bound_service_account_namespaces=bank-vaults-system",
        "token_policies=testy-read",
    )
    bao("kv", "put", "secret/reports/api", "PROBE=revision-a")
    bao("kv", "put", "secret/other/api", "PROBE=other")
    addr = "https://bao.bank-vaults-system.svc:8200"
    apply(
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "secretbinding-settings", "namespace": "bank-vaults-system"},
            "data": {
                "BAO_ADDR": addr,
                "WORKLOAD_TLS_SECRET": "vault-ca",
                "BAO_AUTH_MOUNT": "kubernetes-apps",
            },
        }
    )
    manifest = run(["kubectl", "kustomize", str(BASE)]).stdout
    docs = list(yaml.safe_load_all(manifest))
    for doc in docs:
        apply(doc)
    k("wait", "--for=condition=Established", "crd/secretbindings.vault.security.bank-vaults.io")
    rolebinding("tenant-reports")


def install_components():
    addr = "https://bao.bank-vaults-system.svc:8200"
    selector = {"matchLabels": {"vault-injection": "enabled"}}
    install(
        "vault-secrets-webhook",
        WEBHOOK_CHART,
        "bank-vaults-system",
        {
            "objectSelector": selector,
            "secretsMutation": False,
            "configMapMutation": False,
            "podsFailurePolicy": "Fail",
            "replicaCount": 1,
        },
    )
    k("rollout", "status", "deployment/vault-secrets-webhook", "-n", "bank-vaults-system", "--timeout=150s")
    k(
        "-n",
        "tenant-reports",
        "apply",
        "-f",
        "-",
        data=yaml.safe_dump(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "reloader-ca"},
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["secrets"],
                        "resourceNames": ["vault-ca"],
                        "verbs": ["get"],
                    }
                ],
            }
        ),
    )
    k(
        "-n",
        "tenant-reports",
        "apply",
        "-f",
        "-",
        data=yaml.safe_dump(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "reloader-ca"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reloader-ca"},
                "subjects": [
                    {
                        "kind": "ServiceAccount",
                        "name": "vault-secrets-reloader",
                        "namespace": "bank-vaults-system",
                    }
                ],
            }
        ),
    )
    reloader_values = {
        "collectorSyncPeriod": "3s",
        "reloaderRunPeriod": "5s",
        "env": {
            "VAULT_ADDR": addr,
            "VAULT_PATH": "kubernetes-apps",
            "VAULT_AUTH_METHOD": "kubernetes",
            "VAULT_ROLE": "apps-reloader",
            "VAULT_TLS_SECRET": "vault-ca",
            "VAULT_TLS_SECRET_NS": "tenant-reports",
        },
    }
    rendered = run(
        [
            "helm",
            "template",
            "--skip-tests",
            "vault-secrets-reloader",
            RELOADER_CHART,
            "-n",
            "bank-vaults-system",
            "-f",
            "-",
        ],
        data=yaml.safe_dump(reloader_values),
    ).stdout
    for doc in yaml.safe_load_all(rendered):
        if not doc:
            continue
        if doc["kind"] == "ClusterRole":
            doc["rules"] = [
                {
                    "apiGroups": ["apps"],
                    "resources": ["deployments", "statefulsets", "daemonsets"],
                    "verbs": ["get", "list", "watch"],
                }
            ]
        k("-n", "bank-vaults-system", "apply", "-f", "-", data=yaml.safe_dump(doc))


if __name__ == "__main__":
    import smoke

    setup()
    install_components()
    smoke.test(sys.modules[__name__], str(Path(__file__).parent / "chart"))
