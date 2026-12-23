package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"testing"
)

// Production evidence must remain immutable even when individual command
// implementations evolve. This gate keeps the externally run acceptance and
// release-signoff tools on the shared, race-tested file boundary instead of
// allowing a future change to quietly reintroduce path-based reads or writes.
func TestProductionEvidenceToolsUseSharedFileBoundary(t *testing.T) {
	t.Parallel()
	root := repositoryRoot(t)
	tools := []string{
		"observabilityacceptance",
		"logsacceptance",
		"alertwebhookfixture",
		"alertsacceptance",
		"registryacceptance",
		"productionreport",
		"productionmanifest",
		"productionevidence",
	}
	for _, tool := range tools {
		tool := tool
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(root, "internal", "tools", tool, "main.go")
			file := parseEvidenceTool(t, path)
			if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
				t.Fatal("must import the shared evidencefile package")
			}
			required := map[string]bool{
				"ValidateNewOutput": false,
				"WriteJSON":         false,
				"ReadRegular":       false,
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				identifier, ok := selector.X.(*ast.Ident)
				if !ok {
					return true
				}
				if identifier.Name == "evidencefile" {
					if _, tracked := required[selector.Sel.Name]; tracked {
						required[selector.Sel.Name] = true
					}
				}
				if identifier.Name == "os" && (selector.Sel.Name == "ReadFile" || selector.Sel.Name == "OpenFile") {
					t.Errorf("must not call os.%s; use the shared stable-input or immutable-output boundary", selector.Sel.Name)
				}
				return true
			})
			for operation, present := range required {
				if !present {
					t.Errorf("must call evidencefile.%s", operation)
				}
			}
		})
	}
}

func TestExternalAcceptanceToolsKeepSideEffectFreePreflight(t *testing.T) {
	t.Parallel()
	root := repositoryRoot(t)
	tools := []string{
		"observabilityacceptance",
		"logsacceptance",
		"alertwebhookfixture",
		"alertsacceptance",
		"registryacceptance",
	}
	for _, tool := range tools {
		tool := tool
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(root, "internal", "tools", tool, "main.go")
			file := parseEvidenceTool(t, path)
			hasFunction := false
			hasFlag := false
			hasConfigBranch := false
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if ok && function.Name.Name == "preflight" {
					hasFunction = true
				}
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if ok {
					selector, selectorOK := call.Fun.(*ast.SelectorExpr)
					if selectorOK {
						identifier, identifierOK := selector.X.(*ast.Ident)
						if identifierOK && identifier.Name == "flag" && selector.Sel.Name == "BoolVar" &&
							len(call.Args) >= 2 && stringLiteral(call.Args[1]) == "preflight" {
							hasFlag = true
						}
					}
				}
				selector, ok := node.(*ast.SelectorExpr)
				if ok && selector.Sel.Name == "Preflight" {
					hasConfigBranch = true
				}
				return true
			})
			if !hasFunction || !hasFlag || !hasConfigBranch {
				t.Fatalf("must keep the preflight function, -preflight flag, and config branch (function=%t flag=%t branch=%t)",
					hasFunction, hasFlag, hasConfigBranch)
			}
		})
	}
}

func TestFinalProductionEvidenceKeepsSideEffectFreePreflight(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "productionevidence", "main.go")
	file := parseEvidenceTool(t, path)
	hasFlag := false
	hasConfigBranch := false
	hasExecuteFunction := false
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok && function.Name.Name == "execute" {
			hasExecuteFunction = true
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok {
			selector, selectorOK := call.Fun.(*ast.SelectorExpr)
			if selectorOK {
				identifier, identifierOK := selector.X.(*ast.Ident)
				if identifierOK && identifier.Name == "flag" && selector.Sel.Name == "BoolVar" &&
					len(call.Args) >= 2 && stringLiteral(call.Args[1]) == "preflight" {
					hasFlag = true
				}
			}
		}
		selector, ok := node.(*ast.SelectorExpr)
		if ok && selector.Sel.Name == "Preflight" {
			hasConfigBranch = true
		}
		return true
	})
	if !hasExecuteFunction || !hasFlag || !hasConfigBranch {
		t.Fatalf("must keep testable execution, -preflight flag, and config branch (execute=%t flag=%t branch=%t)",
			hasExecuteFunction, hasFlag, hasConfigBranch)
	}
}

func TestProductionReviewToolsKeepSideEffectFreePreflight(t *testing.T) {
	t.Parallel()
	root := repositoryRoot(t)
	for _, tool := range []string{"productionreport", "productionmanifest"} {
		tool := tool
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(root, "internal", "tools", tool, "main.go")
			file := parseEvidenceTool(t, path)
			hasFlag := false
			hasConfigBranch := false
			hasExecuteFunction := false
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if ok && function.Name.Name == "execute" {
					hasExecuteFunction = true
				}
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if ok {
					selector, selectorOK := call.Fun.(*ast.SelectorExpr)
					if selectorOK {
						identifier, identifierOK := selector.X.(*ast.Ident)
						if identifierOK && identifier.Name == "flag" && selector.Sel.Name == "BoolVar" &&
							len(call.Args) >= 2 && stringLiteral(call.Args[1]) == "preflight" {
							hasFlag = true
						}
					}
				}
				selector, ok := node.(*ast.SelectorExpr)
				if ok && selector.Sel.Name == "Preflight" {
					hasConfigBranch = true
				}
				return true
			})
			if !hasExecuteFunction || !hasFlag || !hasConfigBranch {
				t.Fatalf("must keep testable execution, -preflight flag, and config branch (execute=%t flag=%t branch=%t)",
					hasExecuteFunction, hasFlag, hasConfigBranch)
			}
		})
	}
}

// Candidate identity must have one meaning across every externally run
// acceptance, report, bundle, and promotion command. A shared strict SemVer
// validator prevents one stage from accepting an identity that a later stage
// interprets differently or rejects only after expensive customer testing.
func TestProductionEvidenceToolsUseSharedCandidateVersionValidation(t *testing.T) {
	t.Parallel()
	root := repositoryRoot(t)
	tools := []string{
		"observabilityacceptance",
		"logsacceptance",
		"alertwebhookfixture",
		"alertsacceptance",
		"registryacceptance",
		"productionreport",
		"productionmanifest",
		"productionevidence",
		"productionpromotion",
	}
	for _, tool := range tools {
		tool := tool
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(root, "internal", "tools", tool, "main.go")
			file := parseEvidenceTool(t, path)
			if !importsPath(file, modulePath+"/internal/shared/productionevidence") {
				t.Fatal("must import the shared productionevidence contract")
			}
			hasValidation := false
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if ok && selector.Sel.Name == "ValidCandidateVersion" {
					hasValidation = true
				}
				return true
			})
			if !hasValidation {
				t.Fatal("must call productionevidence.ValidCandidateVersion")
			}
		})
	}
}

func TestAgentEnrollmentFixtureUsesSharedFileBoundary(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "agentenrollmentfixture", "main.go")
	file := parseEvidenceTool(t, path)
	if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
		t.Fatal("must import the shared evidencefile package")
	}
	required := map[string]bool{"ReadRegular": false, "WritePrivate": false}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if identifier.Name == "evidencefile" {
			if _, tracked := required[selector.Sel.Name]; tracked {
				required[selector.Sel.Name] = true
			}
		}
		if identifier.Name == "os" && (selector.Sel.Name == "ReadFile" || selector.Sel.Name == "OpenFile") {
			t.Errorf("must not call os.%s; use the shared stable-input or immutable-output boundary", selector.Sel.Name)
		}
		return true
	})
	for operation, present := range required {
		if !present {
			t.Errorf("must call evidencefile.%s", operation)
		}
	}
}

func TestAgentConformanceFixtureUsesSharedFileBoundary(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "agentconformance", "main.go")
	file := parseEvidenceTool(t, path)
	if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
		t.Fatal("must import the shared evidencefile package")
	}
	required := map[string]bool{
		"ReadRegular":  false,
		"WritePrivate": false,
		"WritePublic":  false,
	}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if identifier.Name == "evidencefile" {
			if _, tracked := required[selector.Sel.Name]; tracked {
				required[selector.Sel.Name] = true
			}
		}
		if identifier.Name == "os" {
			switch selector.Sel.Name {
			case "ReadFile", "OpenFile", "WriteFile", "CreateTemp", "Rename":
				t.Errorf("must not call os.%s; use the shared stable-input or immutable-output boundary", selector.Sel.Name)
			}
		}
		return true
	})
	for operation, present := range required {
		if !present {
			t.Errorf("must call evidencefile.%s", operation)
		}
	}
}

func TestAgentReleaseManifestUsesStableInputs(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "releasemanifest", "main.go")
	file := parseEvidenceTool(t, path)
	if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
		t.Fatal("must import the shared evidencefile package")
	}
	required := map[string]bool{"ReadRegular": false, "DigestRegular": false}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if identifier.Name == "evidencefile" {
			if _, tracked := required[selector.Sel.Name]; tracked {
				required[selector.Sel.Name] = true
			}
		}
		if identifier.Name == "os" && selector.Sel.Name == "ReadFile" {
			t.Error("must not call os.ReadFile for signed Release manifest inputs")
		}
		return true
	})
	for operation, present := range required {
		if !present {
			t.Errorf("must call evidencefile.%s", operation)
		}
	}
}

func TestAgentPackageUsesStableInputsWithoutReopeningArchive(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "agentpackage", "main.go")
	file := parseEvidenceTool(t, path)
	if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
		t.Fatal("must import the shared evidencefile package")
	}
	hasStableRead := false
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if identifier.Name == "evidencefile" && selector.Sel.Name == "ReadRegular" {
			hasStableRead = true
		}
		if identifier.Name == "os" && selector.Sel.Name == "ReadFile" {
			t.Error("must not reopen package inputs or the completed archive through os.ReadFile")
		}
		return true
	})
	if !hasStableRead {
		t.Error("must call evidencefile.ReadRegular for package inputs")
	}
}

func TestCommunityPackageUsesImmutableStreamingOutput(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "communitypackage", "main.go")
	file := parseEvidenceTool(t, path)
	if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
		t.Fatal("must import the shared evidencefile package")
	}
	hasStreamWrite := false
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if identifier.Name == "evidencefile" && selector.Sel.Name == "WritePublicStream" {
			hasStreamWrite = true
		}
		if identifier.Name == "os" {
			switch selector.Sel.Name {
			case "Create", "CreateTemp", "OpenFile", "Rename", "WriteFile":
				t.Errorf("must not call os.%s; use the immutable streaming output boundary", selector.Sel.Name)
			}
		}
		return true
	})
	if !hasStreamWrite {
		t.Error("must call evidencefile.WritePublicStream for the community archive")
	}
}

func TestCommunityManifestUsesStableDigestsAndImmutableOutput(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "communitymanifest", "main.go")
	file := parseEvidenceTool(t, path)
	if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
		t.Fatal("must import the shared evidencefile package")
	}
	required := map[string]bool{
		"DigestRegular":     false,
		"ValidateNewOutput": false,
		"WritePublic":       false,
	}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if identifier.Name == "evidencefile" {
			if _, tracked := required[selector.Sel.Name]; tracked {
				required[selector.Sel.Name] = true
			}
		}
		if identifier.Name == "os" && (selector.Sel.Name == "ReadFile" || selector.Sel.Name == "OpenFile") {
			t.Errorf("must not call os.%s for signed community manifest inputs or output", selector.Sel.Name)
		}
		return true
	})
	for operation, present := range required {
		if !present {
			t.Errorf("must call evidencefile.%s", operation)
		}
	}
}

func TestContainerManifestUsesStableInputsAndImmutableOutput(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repositoryRoot(t), "internal", "tools", "containermanifest", "main.go")
	file := parseEvidenceTool(t, path)
	if !importsPath(file, modulePath+"/internal/shared/evidencefile") {
		t.Fatal("must import the shared evidencefile package")
	}
	required := map[string]bool{
		"ReadRegular":       false,
		"ValidateNewOutput": false,
		"WritePublic":       false,
	}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		identifier, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if identifier.Name == "evidencefile" {
			if _, tracked := required[selector.Sel.Name]; tracked {
				required[selector.Sel.Name] = true
			}
		}
		if identifier.Name == "os" && (selector.Sel.Name == "ReadFile" || selector.Sel.Name == "OpenFile") {
			t.Errorf("must not call os.%s for signed container manifest inputs or output", selector.Sel.Name)
		}
		return true
	})
	for operation, present := range required {
		if !present {
			t.Errorf("must call evidencefile.%s", operation)
		}
	}
}

func parseEvidenceTool(t *testing.T, path string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return file
}

func importsPath(file *ast.File, path string) bool {
	for _, specification := range file.Imports {
		imported, err := strconv.Unquote(specification.Path.Value)
		if err == nil && imported == path {
			return true
		}
	}
	return false
}

func stringLiteral(expression ast.Expr) string {
	literal, ok := expression.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return ""
	}
	value, err := strconv.Unquote(literal.Value)
	if err != nil {
		return ""
	}
	return value
}
