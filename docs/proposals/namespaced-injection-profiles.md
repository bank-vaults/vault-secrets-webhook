# Proposal for namespaced injection profiles

## Use case

A platform team operates many application namespaces. It provisions the namespace,
a workload ServiceAccount and a narrowly scoped Vault policy. An application team
deploys an API and a worker. It should be possible to select credentials and
request a rollout for the API in its Pod template, without repeating a Vault
address, role and list of paths in each controller's configuration.

## Proposed contract

The following resource and annotations illustrate a possible API for discussion.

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
  allowReload: true
```

A Deployment selects the profile by local name in its Pod template:

```yaml
spec:
  template:
    metadata:
      annotations:
        vault.security.bank-vaults.io/injection-profile: app
        vault.security.bank-vaults.io/reload-on-change: "true"
    spec:
      serviceAccountName: reports-api
```

The webhook looks up the profile in the incoming Pod's namespace, checks its
ServiceAccount, and applies the existing vault-env injection mechanism. The
application authenticates with its bound ServiceAccount token. Another workload
in the namespace can run without selecting a profile. Separate profiles and
ServiceAccounts can grant different access to the API and the worker.
Raw annotations continue to work for workloads using the existing mode.

The optional reloader resolves the same reference on the workload's Pod template.
It watches an approved KV v2 path only when the profile permits reload and the
workload requests it. On a version change it triggers a rollout only for the
subscribed workload. Deduplicating watches for a shared backend and path would
keep the polling cost proportional to distinct secrets.

## Ownership and failure behavior

* Platform administrators own profile writes, namespace eligibility and trusted
  backend connection settings. Workloads cannot override the address, TLS trust,
  backend namespace, role or paths of a selected profile through annotations.
  An unqualified profile name always resolves in the workload namespace.
* Vault enforces the binding between Kubernetes namespace, ServiceAccount and
  policy. A profile grants neither impersonation rights nor new backend rights.
  Kubernetes permissions to run workloads under a privileged ServiceAccount
  remain part of the trust boundary.
* The reloader uses its own identity, with access to version metadata for approved
  paths and rollout permissions for approved workloads. It must not forward a
  workload token or follow an arbitrary backend URL from a workload.
* A missing profile, mismatched ServiceAccount or conflicting settings should
  produce an actionable error. An explicitly profiled Pod must not start with
  partial injection. A denied reload must not subscribe the workload.
* An implementation should document how edits and deletion affect running
  workloads, subscriptions and the admission of replacement Pods. Removing a
  profile alone does not revoke a backend policy or erase a running process's
  environment.

## Scope and compatibility

Namespace creation, issuance of backend policies and rotation of actual secret
values remain platform responsibilities. An initial implementation could support
Pod injection and KV v2 changes for Deployments. Installation should be opt-in,
and users of existing annotations should be able to upgrade before adopting
profiles.

[Vault Secrets Reloader PR #726](https://github.com/bank-vaults/vault-secrets-reloader/pull/726)
proposes a namespaced VaultReloader and leaves injection to the webhook. Could
that resource consume a profile reference, or could its controller observe the
workload opt-in directly? Either approach should let operators declare the
approved paths once. Maintainer feedback on ownership of the API and integration
with the reloader would help settle this before implementing the CRD.

## Trying the implementation locally

Install the CRD from `deploy/crds/vaultinjectionprofiles.yaml` before creating a
profile. The CRD lifecycle is owned by the platform. Enable the webhook with
`injectionProfiles.enabled=true` and `podsFailurePolicy=Fail` on a release using
an image built from this branch. Scope the webhook to participating namespaces.
Use an HTTPS Vault endpoint and Kubernetes auth mount in the webhook's default
configuration. Grant the application's Vault role to the named ServiceAccount
in the profile's namespace. The namespace admission selector and profile write
permissions should be platform-managed.

The companion reloader patch is based on PR #726. It uses that operator's
existing per-namespace opt-in (`VaultReloader/default` and its RoleBinding).
Set `namespaced.profileReloaderRole` to a platform-provisioned Vault role bound
to the **controller's** ServiceAccount. Configure both components for the same
backend, Vault namespace and Kubernetes auth mount. Give the controller role
read access to KV v2 metadata for approved paths. It uses its own CA configuration.
A previously released reloader does not resolve these profile references.

The webhook reads the profile at Pod admission. The reloader checks the current
profile when reconciling and again before patching a workload. A profile edit
that changes paths establishes a new polling baseline. To apply changed paths
to running processes immediately, roll out the Deployment. A version change
on an existing subscribed path requests a rollout. Revoking reload permission
or deleting the profile drops the subscription on reconciliation.

Run `go test ./...` in each repository. To exercise CRD registration and Pod
admission against an isolated API server, set `KUBEBUILDER_ASSETS` to an envtest
binary directory and run `go test -tags integration -run TestNamespacedProfileAdmission .`
in the webhook repository. This test runs without a workload cluster or a Vault token.

## Third-party charts with no Pod-template customization

A separate [runnable SecretBinding experiment](../../examples/secretbinding/README.md) targets a Deployment by name and attaches secrets after a chart is installed. It exercises two logical KV paths, a Helm upgrade, selective rotation and removal. The example controller attaches a platform-approved ServiceAccount and reads the same-name profile for path and reload approval. Backend roles and policies remain under platform management.
