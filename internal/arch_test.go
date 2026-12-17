package internal_test

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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

// walkProdGoFiles collects non-test production Go files under dir, skipping
// VCS/vendor/testdata directories and nested Go modules (directories other than
// dir containing their own go.mod, such as repo-root tools/go.mod) while still
// traversing normal nested packages regardless of directory name (e.g.
// internal/provider/tools/).
func walkProdGoFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			if p != dir {
				if _, statErr := os.Stat(filepath.Join(p, "go.mod")); statErr == nil {
					return filepath.SkipDir
				}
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
	sort.Strings(files)
	return files
}

var (
	stdlibOnce sync.Once
	stdlibPkgs map[string]string
	stdlibErr  error
)

func loadStdlibPackages(t *testing.T) map[string]string {
	t.Helper()
	stdlibOnce.Do(func() {
		cmd := exec.Command("go", "list", "-f", "{{.ImportPath}}\t{{.Name}}", "std")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			stdlibErr = fmt.Errorf("go list std failed: %w: %s", err, strings.TrimSpace(stderr.String()))
			return
		}
		stdlibPkgs = make(map[string]string)
		for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
			if line == "" {
				continue
			}
			impPath, pkgName, ok := strings.Cut(line, "\t")
			if ok && impPath != "" && pkgName != "" {
				stdlibPkgs[impPath] = pkgName
			}
		}
	})
	if stdlibErr != nil {
		t.Fatal(stdlibErr)
	}
	return stdlibPkgs
}

var (
	depNamesOnce sync.Once
	depPkgNames  map[string]string
	depNamesErr  error
)

func loadModulePackageNames(t *testing.T, root string) map[string]string {
	t.Helper()
	depNamesOnce.Do(func() {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}\t{{.Name}}", "./...")
		cmd.Dir = root
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			depNamesErr = fmt.Errorf("go list -deps ./... failed: %w: %s", err, strings.TrimSpace(stderr.String()))
			return
		}
		depPkgNames = make(map[string]string)
		for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
			if line == "" {
				continue
			}
			impPath, pkgName, ok := strings.Cut(line, "\t")
			if ok && impPath != "" && pkgName != "" {
				depPkgNames[impPath] = pkgName
			}
		}
	})
	if depNamesErr != nil {
		t.Fatal(depNamesErr)
	}
	return depPkgNames
}

// stubPackageImporter resolves imported package names from Go toolchain
// metadata so go/types populates types.Info.Uses accurately (distinguishing
// *types.PkgName references from shadowing local variables/parameters and
// resolving major-versioned paths like math/rand/v2 -> rand).
type stubPackageImporter struct {
	known map[string]string
	cache map[string]*types.Package
}

func (s *stubPackageImporter) Import(impPath string) (*types.Package, error) {
	if pkg, ok := s.cache[impPath]; ok {
		return pkg, nil
	}
	name := s.known[impPath]
	if name == "" {
		name = inferPackageName(impPath)
	}
	pkg := types.NewPackage(impPath, name)
	pkg.MarkComplete()
	s.cache[impPath] = pkg
	return pkg, nil
}

func inferPackageName(impPath string) string {
	base := path.Base(impPath)
	if isMajorVersionSegment(base) {
		parent := path.Dir(impPath)
		if parent != "." && parent != "/" {
			base = path.Base(parent)
		}
	}
	if idx := strings.LastIndexAny(base, "-."); idx >= 0 && idx+1 < len(base) {
		base = base[idx+1:]
	}
	return base
}

func isMajorVersionSegment(seg string) bool {
	if len(seg) < 2 || seg[0] != 'v' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

func parseFileAndCheckDotImports(fset *token.FileSet, filePath string) (*ast.File, []string, []string, error) {
	f, err := parser.ParseFile(fset, filePath, nil, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	var paths []string
	var violations []string
	for _, imp := range f.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, nil, nil, err
		}
		paths = append(paths, impPath)
		if imp.Name != nil && imp.Name.Name == "." {
			violations = append(violations, fmt.Sprintf("%s: dot-import of %q is forbidden", fset.Position(imp.Pos()), impPath))
		}
	}
	return f, paths, violations, nil
}

func checkHTTPBoundaries(files []string, knownNames map[string]string) ([]string, error) {
	banned := map[string]bool{
		"DefaultClient": true,
		"Get":           true,
		"Post":          true,
		"PostForm":      true,
	}

	byDir := make(map[string][]string)
	for _, filePath := range files {
		dir := filepath.Dir(filePath)
		byDir[dir] = append(byDir[dir], filePath)
	}
	dirs := make([]string, 0, len(byDir))
	for dir := range byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	var violations []string
	for _, dir := range dirs {
		fset := token.NewFileSet()
		var parsed []*ast.File
		for _, filePath := range byDir[dir] {
			f, _, dotViolations, err := parseFileAndCheckDotImports(fset, filePath)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", filePath, err)
			}
			violations = append(violations, dotViolations...)
			parsed = append(parsed, f)
		}

		info := &types.Info{
			Uses: make(map[*ast.Ident]types.Object),
		}
		conf := types.Config{
			Importer: &stubPackageImporter{
				known: knownNames,
				cache: make(map[string]*types.Package),
			},
			Error: func(error) {},
		}
		_, _ = conf.Check(dir, fset, parsed, info)

		for _, f := range parsed {
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || !banned[sel.Sel.Name] {
					return true
				}
				ident, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				pkgName, ok := info.Uses[ident].(*types.PkgName)
				if !ok {
					return true
				}
				if pkgName.Imported().Path() == "net/http" {
					violations = append(violations, fmt.Sprintf("%s: forbidden net/http global %s.%s (use an explicit *http.Client)",
						fset.Position(sel.Pos()), ident.Name, sel.Sel.Name))
				}
				return true
			})
		}
	}
	return violations, nil
}

func checkStdlibOnlyImports(files []string, stdlib map[string]string) ([]string, error) {
	fset := token.NewFileSet()
	var violations []string
	for _, filePath := range files {
		_, paths, dotViolations, err := parseFileAndCheckDotImports(fset, filePath)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", filePath, err)
		}
		violations = append(violations, dotViolations...)
		for _, impPath := range paths {
			if _, ok := stdlib[impPath]; !ok {
				violations = append(violations, fmt.Sprintf("%s: non-stdlib import %q is forbidden", filePath, impPath))
			}
		}
	}
	return violations, nil
}

// TestHTTPBoundaries bans package-level net/http globals (DefaultClient, Get,
// Post, PostForm) across all non-test production Go files, resolving selectors
// via go/types and rejecting dot-imports.
func TestHTTPBoundaries(t *testing.T) {
	root := repoRoot(t)
	files := walkProdGoFiles(t, root)
	if len(files) == 0 {
		t.Fatal("expected production Go files in repository")
	}

	known := make(map[string]string)
	for k, v := range loadStdlibPackages(t) {
		known[k] = v
	}
	for k, v := range loadModulePackageNames(t, root) {
		known[k] = v
	}

	violations, err := checkHTTPBoundaries(files, known)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestSimulatorIndependence ensures internal/testnas production files depend
// strictly on the Go standard library (`go list std`) with zero dot-imports.
func TestSimulatorIndependence(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "testnas")
	files := walkProdGoFiles(t, dir)
	if len(files) == 0 {
		t.Fatalf("expected production Go files in %s", dir)
	}

	violations, err := checkStdlibOnlyImports(files, loadStdlibPackages(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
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
		_, paths, dotViolations, err := parseFileAndCheckDotImports(fset, filePath)
		if err != nil {
			t.Fatalf("parse %s: %v", filePath, err)
		}
		for _, v := range dotViolations {
			t.Error(v)
		}
		for _, impPath := range paths {
			if impPath == "reflect" {
				t.Errorf("%s: reflect import is forbidden in internal/provider production code", filePath)
			}
		}
	}
}

func TestHTTPBoundariesAliasCollisionAndShadowing(t *testing.T) {
	stdlib := loadStdlibPackages(t)

	t.Run("v2_alias_not_overwritten_by_math_rand_v2", func(t *testing.T) {
		dir := t.TempDir()
		src := `package sample

import (
	v2 "net/http"
	"math/rand/v2"
)

func bad() {
	_ = rand.Int()
	_, _ = v2.Get("https://example.invalid")
}
`
		f := filepath.Join(dir, "sample.go")
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkHTTPBoundaries([]string{f}, stdlib)
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 1 || !strings.Contains(violations[0], "v2.Get") {
			t.Fatalf("expected single violation for v2.Get, got: %v", violations)
		}
	})

	t.Run("local_variable_shadowing_import_alias_not_flagged", func(t *testing.T) {
		dir := t.TempDir()
		src := `package sample

import h "net/http"

func okParam(h *h.Client, u string) {
	_, _ = h.Get(u)
}

func okLocal(c *h.Client, u string) {
	h := c
	_, _ = h.Get(u)
}

func bad(u string) {
	_, _ = h.Get(u)
}
`
		f := filepath.Join(dir, "sample.go")
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkHTTPBoundaries([]string{f}, stdlib)
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 1 || !strings.Contains(violations[0], ":15:") || !strings.Contains(violations[0], "h.Get") {
			t.Fatalf("expected only line 15 h.Get violation (not shadowed locals), got: %v", violations)
		}
	})
}

func TestSimulatorIndependenceRejectsDotlessNonStdlib(t *testing.T) {
	dir := t.TempDir()
	src := `package sim

import _ "zz"
`
	f := filepath.Join(dir, "sim.go")
	if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	violations, err := checkStdlibOnlyImports([]string{f}, loadStdlibPackages(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 1 || !strings.Contains(violations[0], `"zz"`) {
		t.Fatalf("expected dotless non-stdlib import \"zz\" to be rejected, got: %v", violations)
	}
}

func TestWalkProdGoFilesIncludesNestedToolsDirAndSkipsSubmodules(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("go.mod", "module example.com/root\n\ngo 1.26\n")
	mustWrite("main.go", "package main\n")
	mustWrite("tools/go.mod", "module example.com/root/tools\n\ngo 1.26\n")
	mustWrite("tools/tools.go", "package tools\n")
	mustWrite("internal/provider/tools/helper.go", "package tools\n")
	mustWrite("internal/provider/tools/helper_test.go", "package tools\n")

	got := walkProdGoFiles(t, root)
	want := []string{
		filepath.Join(root, filepath.FromSlash("internal/provider/tools/helper.go")),
		filepath.Join(root, "main.go"),
	}
	if len(got) != len(want) {
		t.Fatalf("walkProdGoFiles = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("walkProdGoFiles[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
