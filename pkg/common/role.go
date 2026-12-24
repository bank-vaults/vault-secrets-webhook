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
	"fmt"
	"regexp"
	"strings"
	"text/template"
	"text/template/parse"

	"emperror.dev/errors"
)

const maxRoleInput = 4096

var (
	allowedRoleFuncs = map[string]bool{
		"and": true, "or": true, "not": true, "eq": true, "ne": true, "index": true, "print": true, "printf": true,
	}
	unsafeRoleFormat = regexp.MustCompile(`%[^sdv]`)
)

// RenderRole renders a role template. The template can come from an untrusted object,
// so everything that can make its output or runtime grow without limit is rejected.
func RenderRole(role string, fields map[string]string) (string, error) {
	size := len(role)
	for _, value := range fields {
		size += len(value)
	}
	if size > maxRoleInput {
		return "", errors.Errorf("role template and its fields are longer than %d bytes", maxRoleInput)
	}

	tmpl, err := template.New("role").
		Option("missingkey=error").
		Funcs(template.FuncMap{"printf": roleSprintf}).
		Parse(role)
	if err != nil {
		return "", err
	}

	if err := checkRoleNode(tmpl.Root); err != nil {
		return "", err
	}

	var rendered strings.Builder
	if err := tmpl.Execute(&rendered, fields); err != nil {
		return "", err
	}

	return rendered.String(), nil
}

func roleSprintf(format string, args ...any) (string, error) {
	if unsafeRoleFormat.MatchString(strings.ReplaceAll(format, "%%", "")) {
		return "", errors.New("only %s, %d and %v are allowed in printf")
	}

	return fmt.Sprintf(format, args...), nil
}

func checkRoleNode(node parse.Node) error {
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return nil
		}

		return checkRoleNodes(n.Nodes)

	case *parse.IfNode:
		if err := checkRoleNode(n.Pipe); err != nil {
			return err
		}
		if err := checkRoleNode(n.List); err != nil {
			return err
		}

		return checkRoleNode(n.ElseList)

	case *parse.ActionNode:
		return checkRoleNode(n.Pipe)

	case *parse.PipeNode:
		if len(n.Decl) == 0 {
			return checkRoleNodes(n.Cmds)
		}

	case *parse.CommandNode:
		return checkRoleNodes(n.Args)

	case *parse.IdentifierNode:
		if !allowedRoleFuncs[n.Ident] {
			return errors.Errorf("function %s is not allowed", n.Ident)
		}

		return nil

	case *parse.TextNode, *parse.FieldNode, *parse.VariableNode, *parse.DotNode,
		*parse.StringNode, *parse.NumberNode, *parse.BoolNode, *parse.NilNode:
		return nil
	}

	return errors.Errorf("%s is not allowed", node)
}

func checkRoleNodes[T parse.Node](nodes []T) error {
	for _, node := range nodes {
		if err := checkRoleNode(node); err != nil {
			return err
		}
	}

	return nil
}
