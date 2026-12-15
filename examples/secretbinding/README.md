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
2. Install the CRD, controller, RBAC and admission policies from this directory. The example uses Kubernetes 1.30+ admission policies. Supply a trusted CA and connection settings to the controller, including the auth mount, token audience and name of the workload CA Secret. The chart installation for the webhook alone does not install these resources.
3. Enroll the existing namespace. In this example the platform labels `tenant-testy` with `vault.security.bank-vaults.io/project=testy`, provides the trusted CA, and binds `secretbinding-accounts` to the controller there. The prefix must match the namespace name after `tenant-`. Grant binding writes only to the owners of the workloads in that namespace.
4. Configure the controller's projected-token login using the example [ACL](controller-policy.hcl). Give the Reloader its own authentication role with the generated `sb-reloader-read` policy. This demo uses the released Reloader's data reads; its aggregate policy covers only opted-in bindings. The namespaced operator's metadata polling uses different permissions.

The controller reconciles every 15 seconds. It gives each accepted workload a managed ServiceAccount and a Vault role, writes a policy for its exact paths, and patches the Deployment template. If reload is enabled it also creates an update Role restricted to that Deployment name. The first attachment changes the Pod template and initiates a rollout. A custom ServiceAccount or an existing injection setup can report a conflict. For a service that already uses a privileged identity, the platform needs to design that migration separately.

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

The smoke fixture installs an ordinary two-Deployment chart before creating the binding. It tests a denied path, two permitted records, Helm upgrade, rotation and detach with synthetic data. The test bootstraps OpenBao in dev mode inside the disposable cluster.

## Security and lifecycle for review

- Namespace enrollment and workload ownership are trust boundaries. Someone who can deploy arbitrary Pods in an enrolled namespace may be able to use its ServiceAccounts. Protect the namespace label, controller configuration and RBAC. [Kubernetes RBAC practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- The proof of concept gives the controller rights to write backend ACLs. A name prefix limits which policy objects it can edit; the contents of a writable policy can grant broader access. Use an isolated backend for the experiment. Administrators may prefer pre-provisioned roles and policies. [OpenBao policy model](https://openbao.org/docs/concepts/policies/)
- Use one writer per isolated backend. The example reserves the sb-w- role prefix, sb-p- policy prefix and sb-reloader-read policy. It removes matching objects absent from the accepted binding set. Deploying a second controller against the same prefixes can revoke access owned by the first.
- This is a polling, single-writer prototype. Only Deployments and KV v2 under the secret mount are implemented. Review cluster-wide Deployment discovery, conflict handling and field ownership before any shared-cluster installation. A GitOps controller enforcing those same Pod template fields needs explicit ownership rules. The experiment exercises Helm upgrade; continuous drift correction by every GitOps engine has not been tested.
