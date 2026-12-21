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

package webhook

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"

	profileapi "github.com/bank-vaults/vault-secrets-webhook/api/v1alpha1"
	"github.com/bank-vaults/vault-secrets-webhook/pkg/common"
)

const profileAnnotation = "vault.security.bank-vaults.io/injection-profile"

var profileResource = schema.GroupVersionResource{Group: "vault.security.bank-vaults.io", Version: "v1alpha1", Resource: "vaultinjectionprofiles"}
var kvPath = regexp.MustCompile(`^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*/data/[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`)

// ProfileDenial describes an invalid profile request that the caller can correct.
type ProfileDenial struct{ message string }

func (d *ProfileDenial) Error() string { return d.message }

func denyProfile(format string, args ...any) error {
	return &ProfileDenial{message: fmt.Sprintf(format, args...)}
}

// Check before parsing raw annotations so an override cannot short-circuit the guard.
func checkProfileAnnotations(pod *corev1.Pod, name string) error {
	for key := range pod.Annotations {
		if key == common.VaultAgentGeneratedConfigAnnotation && isPodAlreadyMutated(pod) {
			continue // Verify the exact generated value after resolving the role.
		}
		if strings.HasPrefix(key, "vault.security.banzaicloud.io/") ||
			strings.HasPrefix(key, "secrets-webhook.security.bank-vaults.io/") {
			return denyProfile("annotation %s conflicts with injection profile %s", key, name)
		}
	}
	return nil
}

// EnableInjectionProfiles enables namespaced profile reads before serving admission requests.
func (mw *MutatingWebhook) EnableInjectionProfiles(client dynamic.Interface) {
	mw.profiles = client.Resource(profileResource)
}

func (mw *MutatingWebhook) applyInjectionProfile(ctx context.Context, namespace string, pod *corev1.Pod, config *VaultConfig) error {
	name := pod.Annotations[profileAnnotation]
	if namespace == "" || len(validation.IsDNS1123Subdomain(name)) > 0 {
		return denyProfile("expected a local injection profile name and admission namespace")
	}
	resource, err := mw.profiles.Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return denyProfile("injection profile %s/%s not found", namespace, name)
	}
	if err != nil {
		return fmt.Errorf("getting injection profile %s/%s: %w", namespace, name, err)
	}
	if resource.GetDeletionTimestamp() != nil {
		return denyProfile("injection profile %s is being deleted", name)
	}
	var profile profileapi.VaultInjectionProfileSpec
	spec, ok := resource.Object["spec"].(map[string]interface{})
	if !ok {
		return fmt.Errorf("missing injection profile spec")
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(spec, &profile); err != nil {
		return fmt.Errorf("invalid injection profile %s: %w", name, err)
	}
	account := pod.Spec.ServiceAccountName
	if account == "" {
		account = "default"
	}
	if profile.ServiceAccountName != account {
		return denyProfile("injection profile %s requires ServiceAccount %s", name, profile.ServiceAccountName)
	}
	if len(validation.IsDNS1123Subdomain(profile.Role)) > 0 ||
		len(validation.IsDNS1123Subdomain(profile.ServiceAccountName)) > 0 ||
		len(profile.Paths) == 0 || len(profile.Paths) > 100 {
		return denyProfile("invalid role, ServiceAccount or paths in injection profile %s", name)
	}
	seen := make(map[string]bool, len(profile.Paths))
	for _, path := range profile.Paths {
		dataSegments := 0
		for segment := range strings.SplitSeq(path, "/") {
			if segment == "data" {
				dataSegments++
			}
		}
		if len(path) > 512 || seen[path] || !kvPath.MatchString(path) || dataSegments != 1 {
			return denyProfile("injection profile %s requires distinct unversioned KV v2 paths", name)
		}
		seen[path] = true
	}
	config.Role = profile.Role
	config.AuthMethod = "kubernetes"
	config.VaultEnvFromPath = strings.Join(profile.Paths, ",")
	if config.Token != "" || config.SkipVerify || !strings.HasPrefix(config.Addr, "https://") {
		return fmt.Errorf("profile injection requires Kubernetes authentication and TLS verification")
	}
	if !isPodAlreadyMutated(pod) {
		return nil
	}
	return checkProfileReinvocation(pod, *config)
}

func checkProfileReinvocation(pod *corev1.Pod, config VaultConfig) error {
	hasInit := slices.ContainsFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == "copy-vault-env" })
	if !hasInit {
		return denyProfile("injection profile requires the reserved volume name %s", VaultEnvVolumeName)
	}
	generated, present := pod.Annotations[common.VaultAgentGeneratedConfigAnnotation]
	wantGenerated := (config.UseAgent || config.CtConfigMap != "") && config.AgentConfigMap == ""
	if present != wantGenerated || (present && generated != getVaultAgentConfig(config)) {
		return denyProfile("unexpected generated Vault agent configuration")
	}
	// A later webhook can add a sidecar. Never implicitly give it the profile's secrets.
	found := false
	for _, c := range pod.Spec.Containers {
		wrapped := slices.Equal(c.Command, []string{"/vault/vault-env"})
		mounted := slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == VaultEnvVolumeName })
		if !wrapped && !mounted {
			continue
		}
		if !wrapped || !mounted ||
			!slices.Contains(c.Env, corev1.EnvVar{Name: "VAULT_ROLE", Value: config.Role}) ||
			!slices.Contains(c.Env, corev1.EnvVar{Name: "VAULT_ENV_FROM_PATH", Value: config.VaultEnvFromPath}) {
			return denyProfile("incomplete injection for container %s", c.Name)
		}
		found = true
	}
	if !found {
		return denyProfile("no injected application container found")
	}
	return nil
}
