package architecture

import (
	"go/ast"
	"path/filepath"
	"testing"
)

func TestReleaseArtifactToolsUseSharedVersionIdentity(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"communitymanifest": "ValidBareVersion",
		"communitypackage":  "ValidBareVersion",
		"releasemanifest":   "ValidBareVersion",
		"agentpackage":      "ValidCandidateVersion",
		"adjacentrelease":   "ValidTag",
	}
	for tool, validator := range tests {
		tool, validator := tool, validator
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(repositoryRoot(t), "internal", "tools", tool, "main.go")
			file := parseEvidenceTool(t, path)
			if !importsPath(file, modulePath+"/internal/shared/releaseidentity") {
				t.Fatal("must import the shared releaseidentity package")
			}
			found := false
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != validator {
					return true
				}
				identifier, ok := selector.X.(*ast.Ident)
				if ok && identifier.Name == "releaseidentity" {
					found = true
				}
				return true
			})
			if !found {
				t.Fatalf("must call releaseidentity.%s", validator)
			}
		})
	}
}
