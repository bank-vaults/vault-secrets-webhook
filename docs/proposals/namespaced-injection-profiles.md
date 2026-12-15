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
