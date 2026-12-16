# Attach Vault secrets to a third-party Helm release

This opt-in experiment attaches a namespaced `SecretBinding` to an existing Deployment. It uses the published webhook and the annotation-driven Reloader. Its CRD and separate controller are installed only by the example. The proposal asks whether Bank-Vaults should own workload attachment and whether identity provisioning belongs in a separate controller.

[Пример подключения на русском](README.ru.md)

## Application example

Consider a release with two Deployments, `testy-backend` and `testy-celery`, in `tenant-testy`. After the platform enrolls the namespace, the application owner commits one resource for each workload that needs secrets. The chart can come from an external registry.

```yaml
apiVersion: vault.security.bank-vaults.io/v1alpha1
kind: SecretBinding
metadata:
  name: testy-backend
  namespace: tenant-testy
spec:
  workloadRef:
    kind: Deployment
    name: testy-backend
  paths:
    - secret/testy/backend
    - secret/testy/shared
  reloadOnChange: true
```

This imports both KV v2 records into backend containers at startup. Use separate field names across records. The API accepts complete logical paths under the project's mount and prefix. It converts them to KV v2 data paths internally. A new version of either record can trigger a backend rollout. Celery continues running with its existing environment. To give Celery its own secret, apply the second example. Its reload option defaults to false. [Backend manifest](samples/backend.yaml) · [Celery manifest](samples/celery.yaml)

For Flux or Argo CD, deliver the binding to the cluster and namespace containing the **rendered Deployment**. A HelmRelease stored in a management cluster can target another cluster. Appending a second document to the management overlay can put the binding in the wrong cluster. Configure a sync targeting the workload cluster once, then add bindings to that directory.

## Platform setup and ownership

The executable setup in [tests/run.py](tests/run.py) bootstraps a disposable cluster. It illustrates the following platform responsibilities.

1. Install the webhook and vault-env, configure verified HTTPS to Vault or OpenBao, and configure Kubernetes authentication. Install the Reloader for automatic rotation. Ensure a Pod with the injection label matches the webhook and set its failure policy to Fail.
2. Install the [profile CRD](../../deploy/crds/vaultinjectionprofiles.yaml), then install the resources in this directory. The validating admission policies require Kubernetes 1.30+. Configure the backend address, auth mount and trusted workload CA Secret name in the controller settings. Only the Kubernetes API is contacted by the binding controller.
3. Enroll the existing namespace. Label `tenant-testy` with `vault.security.bank-vaults.io/project=testy`, install the trusted workload CA and bind the controller's namespace Role as shown in the fixture. Protect changes to namespace labels, injection profiles and platform ServiceAccounts.
4. Provision the workload identity and backend policy through the platform's normal process. Bind the backend role to the dedicated ServiceAccount, namespace and audience, and grant read access to the exact KV paths. Provision the Reloader's own read policy separately. Publish the [platform profile and ServiceAccount](samples/platform-profile.yaml) in the workload namespace. The profile name must match the Deployment, its account uses the reserved `sb-w-` prefix and its paths use KV v2 API syntax. The application binding can select a subset of those paths, and can request rotation when the profile allows it.

The controller records which Pod-template fields it attached. It patches the Deployment with its resource version and creates workload-scoped Kubernetes RBAC for Reloader when requested. A conflict with an existing ServiceAccount or injection configuration is visible in binding status. An independently changed managed field produces `AttachmentConflict`; further reconciles preserve that edit. Restore the recorded field to resume management, or delete the binding to release ownership. A finalizer detaches fields still matching the recorded values. Keep the controller and its namespace Role available during deletion.

## Check, rotate and remove

```sh
kubectl -n tenant-testy apply -f samples/backend.yaml
kubectl -n tenant-testy wait --for=condition=Ready secretbinding/testy-backend --timeout=2m
kubectl -n tenant-testy rollout status deployment/testy-backend
```

Ready indicates that access was configured. Exercise the application to verify that the process received the expected value. Record both Pod UIDs, rotate a synthetic field in the shared path and check that only the opted-in backend gets a new Pod. The fixture also runs a Helm upgrade and checks an existing envFrom field.

Remove the binding to detach the workload. Wait for the original ServiceAccount and a ready replacement Pod before removing the controller. Removing the CRD first loses the desired state. External credentials already consumed by a process may require rotation at their issuer.

## Run the experiment

Use a fresh Minikube profile, Docker, kubectl, Helm, OpenSSL and Python with PyYAML. From this directory:

```sh
export KUBECONFIG="$(mktemp -d)/config"
minikube start -p sb-pilot-demo --driver=docker --kubernetes-version=v1.35.1
helm pull oci://ghcr.io/bank-vaults/helm-charts/vault-secrets-webhook --version 1.23.1
helm pull oci://ghcr.io/bank-vaults/helm-charts/vault-secrets-reloader --version 0.5.1
python3 -B -m unittest discover -s tests
python3 -B tests/run.py sb-pilot-demo ./vault-secrets-webhook-1.23.1.tgz ./vault-secrets-reloader-0.5.1.tgz
minikube delete -p sb-pilot-demo
```

The smoke fixture installs an ordinary two-Deployment chart before creating the binding. It exercises a denied path, two permitted records, Helm upgrade, rotation and detach. It also removes a managed annotation externally and checks the Deployment generation across another reconcile. Sentinel ACLs and roles, the original Secret resource version, and KV record versions are compared using synthetic data. The test bootstraps OpenBao in dev mode inside the disposable cluster.

## Security and lifecycle for review

- Namespace enrollment and workload ownership are trust boundaries. Someone who can deploy arbitrary Pods in an enrolled namespace may be able to use its ServiceAccounts. Protect the namespace label, controller configuration and RBAC. [Kubernetes RBAC practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- The binding controller has no backend login, backend client or ACL management permissions. Platform roles and policies have independent lifecycles. Deleting a binding does not revoke a backend identity or credentials already obtained by a process. Revoke them at the backend if required.
- Polling runs every 15 seconds. Only Deployments and KV v2 under the secret mount are implemented. An invalid or withdrawn grant detaches previously applied fields when they can be identified. Already running processes retain their environment until the rollout completes.
- For anyone testing the earlier ACL-writing prototype, detach its bindings and wait for rollouts before replacing it. Retire its backend login and review its generated roles and policies manually. The new controller does not adopt old ownership records or clean up old backend objects.
