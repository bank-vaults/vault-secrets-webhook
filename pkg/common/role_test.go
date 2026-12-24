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

package common

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var roleFields = map[string]string{"name": "app", "namespace": "tenant", "serviceaccount": "sa"}

func TestRenderRole(t *testing.T) {
	tests := map[string]string{
		"plain-role":                                           "plain-role",
		"{{ .namespace }}-{{ .serviceaccount }}":               "tenant-sa",
		"{{ $.namespace }}":                                    "tenant",
		`{{ index . "namespace" }}`:                            "tenant",
		`{{ printf "%s_%s" .namespace .name }}`:                "tenant_app",
		`{{ print .namespace "-" .name }}`:                     "tenant-app",
		`{{ .name | printf "app-%s" }}`:                        "app-app",
		`{{ if eq .namespace "tenant" }}a{{ else }}b{{ end }}`: "a",
		`{{ if and (ne .name "x") (not (eq .name "y")) }}a{{ else if .name }}b{{ end }}`: "a",
		"{{/* comment */}}role": "role",
	}
	for role, expected := range tests {
		t.Run(role, func(t *testing.T) {
			actual, err := RenderRole(role, roleFields)
			require.NoError(t, err)
			assert.Equal(t, expected, actual)
		})
	}
}

func TestRenderRoleRejectsUnboundedTemplates(t *testing.T) {
	tests := map[string]string{
		"{{ range 3 }}x{{ end }}":                                "not allowed",
		"{{ if .name }}{{ range 3 }}x{{ end }}{{ end }}":         "not allowed",
		"{{ if .no }}{{ else }}{{ range 3 }}x{{ end }}{{ end }}": "not allowed",
		"{{ with print . . }}{{ print . . }}{{ end }}":           "not allowed",
		"{{ $x := .name }}{{ $x }}":                              "not allowed",
		"{{ if $x := .name }}{{ $x }}{{ end }}":                  "not allowed",
		`{{ define "a" }}x{{ end }}{{ template "a" }}`:           "not allowed",
		`{{ block "a" . }}x{{ end }}`:                            "not allowed",
		`{{ js "'" }}`:                                           "function js is not allowed",
		`{{ print (js "'") }}`:                                   "function js is not allowed",
		`{{ printf "%9s" .name }}`:                               "only %s, %d and %v are allowed",
		`{{ printf "%*s" 9 .name }}`:                             "only %s, %d and %v are allowed",
		`{{ printf "%[1]*[2]s" 9 .name }}`:                       "only %s, %d and %v are allowed",
		`{{ printf "%%%9s" .name }}`:                             "only %s, %d and %v are allowed",
		`{{ printf "%q" .name }}`:                                "only %s, %d and %v are allowed",
		"{{ .missing }}":                                         "map has no entry",
		"{{ .name":                                               "unclosed action",
	}
	for role, expected := range tests {
		t.Run(role, func(t *testing.T) {
			_, err := RenderRole(role, roleFields)
			require.ErrorContains(t, err, expected)
		})
	}
}

func TestRenderRoleRejectsLargeInput(t *testing.T) {
	tests := map[string]struct{ role, path string }{
		"many references to a long field": {role: "{{ print" + strings.Repeat(" .", 1000) + " }}", path: strings.Repeat("x", 4096)},
		"long template":                   {role: strings.Repeat("{{ .name }}", 1000)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := RenderRole(tt.role, map[string]string{"name": "app", "path": tt.path})
			require.ErrorContains(t, err, "longer than 4096 bytes")
		})
	}
}

func TestRenderRoleErrorOmitsFormat(t *testing.T) {
	_, err := RenderRole(`{{ printf (print .name "%q") }}`, roleFields)
	require.ErrorContains(t, err, "are allowed in printf")
	assert.NotContains(t, err.Error(), "app%q")
}
