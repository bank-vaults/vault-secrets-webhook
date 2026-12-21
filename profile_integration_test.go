//go:build integration

// Copyright © 2026 Bank-Vaults Maintainers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"

	"github.com/bank-vaults/vault-secrets-webhook/pkg/webhook"
	"github.com/prometheus/client_golang/prometheus"
	whmetrics "github.com/slok/kubewebhook/v2/pkg/metrics/prometheus"
	"github.com/slok/kubewebhook/v2/pkg/webhook/mutating"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admission "k8s.io/api/admissionregistration/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Read the chart's actual selectors and failure policies rather than duplicating them here.
func renderPodHooks(t *testing.T, enabled string) []admission.MutatingWebhook {
	t.Helper()
	cmd := exec.Command("helm", "template", "test", "deploy/charts/vault-secrets-webhook", "--kube-version", "1.35.0",
		"--show-only", "templates/apiservice-webhook.yaml", "--set", "secretsMutation=false,injectionProfiles.enabled="+enabled,
		"--set", "pods.matchConditions[0].name=custom", "--set-string", "pods.matchConditions[0].expression=true")
	output, err := cmd.Output()
	require.NoError(t, err)
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(output), 4096)
	for {
		var config admission.MutatingWebhookConfiguration
		require.NoError(t, decoder.Decode(&config))
		if config.Kind == "MutatingWebhookConfiguration" {
			return config.Webhooks
		}
	}
}

func TestNamespacedProfileAdmission(t *testing.T) {
	// Always use a fresh local control plane, even if a developer has a kubeconfig.
	testEnv := &envtest.Environment{UseExistingCluster: ptr.To(false), CRDDirectoryPaths: []string{"deploy/charts/vault-secrets-webhook/crds"}, ErrorIfCRDPathMissing: true}
	cfg, err := testEnv.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, testEnv.Stop()) })
	ctx := t.Context()
	kube, err := kubernetes.NewForConfig(cfg)
	require.NoError(t, err)
	client, err := dynamic.NewForConfig(cfg)
	require.NoError(t, err)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("KUBERNETES_NAMESPACE", "system")
	mw, err := webhook.NewMutatingWebhook(logger, kube)
	require.NoError(t, err)
	mw.EnableInjectionProfiles(client)
	metrics, err := whmetrics.NewRecorder(whmetrics.RecorderConfig{Registry: prometheus.NewRegistry()})
	require.NoError(t, err)
	server := httptest.NewTLSServer(handlerFor(mutating.WebhookConfig{ID: "test-profile", Obj: &core.Pod{}, Mutator: mutating.MutatorFunc(mw.VaultSecretsMutator), Logger: webhook.NewWhLogger(logger)}, metrics))
	defer server.Close()
	legacy := renderPodHooks(t, "false")
	require.Len(t, legacy, 1)
	require.Equal(t, admission.Ignore, *legacy[0].FailurePolicy)
	require.Len(t, legacy[0].MatchConditions, 1)
	hooks := renderPodHooks(t, "true")
	require.Len(t, hooks, 2)
	require.Equal(t, admission.Ignore, *hooks[0].FailurePolicy)
	require.Equal(t, admission.Fail, *hooks[1].FailurePolicy)
	for i := range hooks {
		require.Len(t, hooks[i].MatchConditions, 2)
		require.Equal(t, "custom", hooks[i].MatchConditions[0].Name)
		hooks[i].ClientConfig = admission.WebhookClientConfig{URL: &server.URL, CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
	}
	_, err = kube.AdmissionregistrationV1().MutatingWebhookConfigurations().Create(ctx, &admission.MutatingWebhookConfiguration{
		ObjectMeta: meta.ObjectMeta{Name: "profiles"}, Webhooks: hooks,
	}, meta.CreateOptions{})
	require.NoError(t, err)
	for _, ns := range []string{"reports", "books"} {
		_, err = kube.CoreV1().Namespaces().Create(ctx, &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ns}}, meta.CreateOptions{})
		require.NoError(t, err)
		_, err = kube.CoreV1().ServiceAccounts(ns).Create(ctx, &core.ServiceAccount{ObjectMeta: meta.ObjectMeta{Name: "api"}}, meta.CreateOptions{})
		require.NoError(t, err)
	}
	resource := schema.GroupVersionResource{Group: "vault.security.bank-vaults.io", Version: "v1alpha1", Resource: "vaultinjectionprofiles"}
	_, err = client.Resource(resource).Namespace("reports").Create(ctx, &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vault.security.bank-vaults.io/v1alpha1", "kind": "VaultInjectionProfile", "metadata": map[string]interface{}{"name": "app"},
		"spec": map[string]interface{}{"role": "api", "serviceAccountName": "api", "paths": []interface{}{"secret/data/reports/app"}},
	}}, meta.CreateOptions{})
	require.NoError(t, err)
	create := func(ctx context.Context, ns string) (*core.Pod, error) {
		pod := &core.Pod{ObjectMeta: meta.ObjectMeta{GenerateName: "example-", Annotations: map[string]string{"vault.security.bank-vaults.io/injection-profile": "app"}}, Spec: core.PodSpec{ServiceAccountName: "api", Containers: []core.Container{{Name: "api", Image: "example/api", Command: []string{"serve"}}}}}
		return kube.CoreV1().Pods(ns).Create(ctx, pod, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
	}
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		pod, err := create(ctx, "reports")
		if !assert.NoError(check, err) {
			return
		}
		assert.Equal(check, []string{"/vault/vault-env"}, pod.Spec.Containers[0].Command)
		assert.Contains(check, pod.Spec.Containers[0].Env, core.EnvVar{Name: "VAULT_ENV_FROM_PATH", Value: "secret/data/reports/app"})
	}, 15*time.Second, 200*time.Millisecond)
	_, err = create(ctx, "books")
	require.ErrorContains(t, err, "denied the request")
	require.ErrorContains(t, err, "injection profile books/app")

	profiles := client.Resource(resource).Namespace("reports")
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"invalid role", "role", "invalid..name"},
		{"invalid account", "serviceAccountName", "a.-b"},
		{"pinned path", "paths", []any{"secret/data/foo#v1"}},
		{"duplicate data segment", "paths", []any{"secret/data/data/foo"}},
		{"empty paths", "paths", []any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := map[string]any{"role": "api", "serviceAccountName": "api", "paths": []any{"kv/data/test"}}
			spec[tc.field] = tc.value
			_, err := profiles.Create(ctx, &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "vault.security.bank-vaults.io/v1alpha1", "kind": "VaultInjectionProfile",
				"metadata": map[string]any{"name": "invalid"}, "spec": spec,
			}}, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
			require.True(t, apierrors.IsInvalid(err), "expected CRD validation error, got %v", err)
		})
	}
	require.NoError(t, profiles.Delete(ctx, "app", meta.DeleteOptions{}))
	_, err = create(ctx, "reports")
	require.ErrorContains(t, err, "injection profile reports/app not found")

	// An unavailable endpoint must block only the profiled request.
	server.Close()
	_, err = create(ctx, "reports")
	require.ErrorContains(t, err, "failed calling webhook")
	require.ErrorContains(t, err, "profiled-pods.")
	ordinary := &core.Pod{ObjectMeta: meta.ObjectMeta{GenerateName: "ordinary-"}, Spec: core.PodSpec{ServiceAccountName: "api", Containers: []core.Container{{Name: "api", Image: "example/api"}}}}
	_, err = kube.CoreV1().Pods("reports").Create(ctx, ordinary, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
	require.NoError(t, err)
}
