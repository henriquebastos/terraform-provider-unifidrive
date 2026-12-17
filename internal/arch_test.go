package internal_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Dir(wd)
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("expected go.mod at %s: %v", root, err)
	}
	return root
}

func walkProdGoFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "tools" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return files
}

func parseImports(t *testing.T, fset *token.FileSet, filePath string) (*ast.File, map[string]string, []string) {
	t.Helper()
	f, err := parser.ParseFile(fset, filePath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filePath, err)
	}
	aliases := make(map[string]string, len(f.Imports))
	paths := make([]string, 0, len(f.Imports))
	for _, imp := range f.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("unquote import in %s: %v", filePath, err)
		}
		paths = append(paths, impPath)
		if imp.Name != nil {
			if imp.Name.Name == "." {
				t.Errorf("%s: dot-import of %q is forbidden", fset.Position(imp.Pos()), impPath)
				continue
			}
			if imp.Name.Name == "_" {
				continue
			}
			aliases[imp.Name.Name] = impPath
			continue
		}
		parts := strings.Split(impPath, "/")
		aliases[parts[len(parts)-1]] = impPath
	}
	return f, aliases, paths
}

func isStdlibImport(impPath string) bool {
	first, _, _ := strings.Cut(impPath, "/")
	return first != "" && !strings.Contains(first, ".")
}

// TestHTTPBoundaries bans package-level net/http globals (DefaultClient, Get,
// Post, PostForm) across all non-test production Go files, resolving import
// aliases and rejecting dot-imports.
func TestHTTPBoundaries(t *testing.T) {
	root := repoRoot(t)
	files := walkProdGoFiles(t, root)
	if len(files) == 0 {
		t.Fatal("expected production Go files in repository")
	}

	banned := map[string]bool{
		"DefaultClient": true,
		"Get":           true,
		"Post":          true,
		"PostForm":      true,
	}

	fset := token.NewFileSet()
	for _, filePath := range files {
		f, aliases, _ := parseImports(t, fset, filePath)
		httpAliases := make(map[string]bool)
		for alias, impPath := range aliases {
			if impPath == "net/http" {
				httpAliases[alias] = true
			}
		}
		if len(httpAliases) == 0 {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if httpAliases[ident.Name] && banned[sel.Sel.Name] {
				t.Errorf("%s: forbidden net/http global %s.%s (use an explicit *http.Client)",
					fset.Position(sel.Pos()), ident.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

// TestSimulatorIndependence ensures internal/testnas production files depend
// strictly on the Go standard library (zero repo-internal or third-party
// imports, zero dot-imports).
func TestSimulatorIndependence(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "testnas")
	files := walkProdGoFiles(t, dir)
	if len(files) == 0 {
		t.Fatalf("expected production Go files in %s", dir)
	}

	fset := token.NewFileSet()
	for _, filePath := range files {
		_, _, paths := parseImports(t, fset, filePath)
		for _, impPath := range paths {
			if !isStdlibImport(impPath) {
				t.Errorf("%s: internal/testnas must import stdlib only, found %q", filePath, impPath)
			}
		}
	}
}

// TestNoReflectInProvider ensures non-test internal/provider production files
// never import reflect.
func TestNoReflectInProvider(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "provider")
	files := walkProdGoFiles(t, dir)
	if len(files) == 0 {
		t.Fatalf("expected production Go files in %s", dir)
	}

	fset := token.NewFileSet()
	for _, filePath := range files {
		_, _, paths := parseImports(t, fset, filePath)
		for _, impPath := range paths {
			if impPath == "reflect" {
				t.Errorf("%s: reflect import is forbidden in internal/provider production code", filePath)
			}
		}
	}
}
