// Copyright © 2026 Contributors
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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
)

const profileAnnotation = "vault.security.bank-vaults.io/injection-profile"
const profileReloadAnnotation = "vault.security.bank-vaults.io/reload-on-change"

var profileResource = schema.GroupVersionResource{Group: "vault.security.bank-vaults.io", Version: "v1alpha1", Resource: "vaultinjectionprofiles"}
var kvPath = regexp.MustCompile(`^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*/data/[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`)

type injectionProfile struct {
	ServiceAccountName string   `json:"serviceAccountName"`
	Role               string   `json:"role"`
	Paths              []string `json:"paths"`
	AllowReload        bool     `json:"allowReload"`
}

// EnableInjectionProfiles enables namespaced profile reads before serving admission requests.
func (mw *MutatingWebhook) EnableInjectionProfiles(client dynamic.Interface) {
	mw.profiles = client.Resource(profileResource)
}

func (mw *MutatingWebhook) applyInjectionProfile(ctx context.Context, namespace string, pod *corev1.Pod, config *VaultConfig) error {
	name, requested := pod.Annotations[profileAnnotation]
	reload, hasReload := pod.Annotations[profileReloadAnnotation]
	if !requested {
		if hasReload {
			return fmt.Errorf("%s requires %s", profileReloadAnnotation, profileAnnotation)
		}
		return nil
	}
	if mw.profiles == nil {
		return fmt.Errorf("injection profiles are disabled")
	}
	if namespace == "" || len(validation.IsDNS1123Subdomain(name)) > 0 {
		return fmt.Errorf("expected a local injection profile name and admission namespace")
	}
	if hasReload && reload != "true" && reload != "false" {
		return fmt.Errorf("%s must be true or false", profileReloadAnnotation)
	}
	for key := range pod.Annotations {
		if strings.HasPrefix(key, "vault.security.banzaicloud.io/") || strings.HasPrefix(key, "secrets-webhook.security.bank-vaults.io/") || key == "secrets-reloader.security.bank-vaults.io/reload-on-secret-change" {
			return fmt.Errorf("annotation %s conflicts with injection profile %s", key, name)
		}
	}
	resource, err := mw.profiles.Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("getting injection profile %s/%s: %w", namespace, name, err)
	}
	if resource.GetDeletionTimestamp() != nil {
		return fmt.Errorf("injection profile %s is being deleted", name)
	}
	var profile injectionProfile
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
		return fmt.Errorf("injection profile %s requires ServiceAccount %s", name, profile.ServiceAccountName)
	}
	if reload == "true" && !profile.AllowReload {
		return fmt.Errorf("injection profile %s does not permit reload", name)
	}
	if len(validation.IsDNS1123Subdomain(profile.Role)) > 0 || len(profile.Paths) == 0 {
		return fmt.Errorf("invalid role or missing paths in injection profile %s", name)
	}
	for _, path := range profile.Paths {
		dataSegments := 0
		for segment := range strings.SplitSeq(path, "/") {
			if segment == "data" {
				dataSegments++
			}
		}
		if !kvPath.MatchString(path) || dataSegments != 1 {
			return fmt.Errorf("injection profile %s requires unversioned KV v2 paths", name)
		}
	}
	config.Role = profile.Role
	config.AuthMethod = "kubernetes"
	config.VaultEnvFromPath = strings.Join(profile.Paths, ",")
	if config.Token != "" || config.SkipVerify || !strings.HasPrefix(config.Addr, "https://") {
		return fmt.Errorf("profile injection requires Kubernetes authentication and TLS verification")
	}
	if isPodAlreadyMutated(pod) {
		// Other mutators may trigger reinvocation. Accept an intact injection,
		// but do not let an unrelated volume silently suppress mutation.
		hasInit := slices.ContainsFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == "copy-vault-env" })
		if !hasInit {
			return fmt.Errorf("injection profile requires the reserved volume name %s", VaultEnvVolumeName)
		}
		for _, container := range pod.Spec.Containers {
			if !slices.Equal(container.Command, []string{"/vault/vault-env"}) ||
				!slices.Contains(container.Env, corev1.EnvVar{Name: "VAULT_ROLE", Value: config.Role}) ||
				!slices.Contains(container.Env, corev1.EnvVar{Name: "VAULT_ENV_FROM_PATH", Value: config.VaultEnvFromPath}) {
				return fmt.Errorf("incomplete injection for container %s using profile %s", container.Name, name)
			}
		}
	}
	return nil
}
