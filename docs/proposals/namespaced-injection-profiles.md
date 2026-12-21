# Namespaced injection profiles

A platform team can define a Vault role and KV v2 paths once per namespace.
A Pod selects a profile by name. The webhook checks the Pod's ServiceAccount
and uses the existing vault-env injection mechanism. This proposal covers Pod
admission only. It does not patch Deployments or trigger rollouts.

## Access model

Profiles are a convenience for sharing settings. They do not enforce a path
allowlist. Profile paths add to any explicit `vault:` references in the Pod.
A workload can omit the profile and use raw annotations. Restrict access in
Vault with a policy on the exact paths and bind the role to the ServiceAccount,
namespace and intended token audience. Control who can deploy Pods using that
account and who can write profiles. Give independent workloads separate roles
and ServiceAccounts where access differs.

The webhook reads the profile from the admission namespace. Its role only
needs `get` on profiles. It supplies the defaults for the Vault address, auth
mount, namespace and TLS trust. Use HTTPS with certificate verification and
Kubernetes authentication. Mixing a profile with raw injection annotations
is rejected. The generated Vault Agent configuration is accepted on
reinvocation only if it matches the resolved settings. Containers added by a
later webhook do not automatically receive the profile's secrets.

## Install

Use Kubernetes 1.30 or later and a webhook image built from this branch.
The chart ships the generated CRD in its `crds/` directory. Helm installs
missing CRDs on a fresh install, even when profile lookups are disabled.
For an existing release or a schema update, review the CRD diff and apply it
before enabling the feature. Helm does not upgrade or delete CRDs for you.

```sh
kubectl apply -f deploy/charts/vault-secrets-webhook/crds/
```

Set `injectionProfiles.enabled: true` in your Helm values. Configure the
trusted endpoint and CA using the webhook defaults. For example, with a CA
Secret named `vault-ca` in each workload namespace:

```yaml
injectionProfiles:
  enabled: true
env:
  VAULT_ADDR: https://vault.example.org
  VAULT_PATH: kubernetes
  VAULT_TLS_SECRET: vault-ca
```

The feature defaults to off. In that mode the webhook ignores the profile
annotation, creates no profile RBAC rule and retains normal annotation
processing. With profiles enabled, a second Pod webhook uses
`failurePolicy: Fail` only for Pods with the profile annotation. Other Pods
keep `podsFailurePolicy`. Both entries respect the configured selectors and
match conditions. A Pod outside that scope can start without injection.
Check the selectors before deploying a workload that depends on a profile.

## Example

Provision the ServiceAccount and Vault role first. The platform creates:

```yaml
apiVersion: vault.security.bank-vaults.io/v1alpha1
kind: VaultInjectionProfile
metadata:
  namespace: reports
  name: app
spec:
  serviceAccountName: reports-api
  role: reports-api
  paths:
    - secret/data/reports/app
```

The application team selects it in the Deployment's Pod template:

```yaml
spec:
  template:
    metadata:
      annotations:
        vault.security.bank-vaults.io/injection-profile: app
    spec:
      serviceAccountName: reports-api
```

## Changes and removal

Changes affect new Pods. Existing processes retain their environment.
Deleting the profile or changing its required account blocks replacement
Pods that still use the old reference or account. To migrate, create a new
profile, update the Pod template, wait for the rollout and then remove the
old profile. Before disabling lookups, migrate all workloads off profiles.
Revoke credentials or permissions separately at the backend.

## Verification

Run `make generate-profiles` after changing the Go API types. CI checks the
generated CRD, renders the chart with Helm and exercises admission against
an isolated Kubernetes API server. For local checks, install Helm and set
`KUBEBUILDER_ASSETS` to an envtest binary directory.

```sh
go test -race ./...
go test -tags integration -run '^TestNamespacedProfileAdmission$' .
```
