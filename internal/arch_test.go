package internal_test

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/constant"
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
	"unicode"
	"unicode/utf8"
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
	known      map[string]string
	cache      map[string]*types.Package
	extraTypes map[string]func(*types.Package)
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
	if populate := s.extraTypes[impPath]; populate != nil {
		populate(pkg)
	}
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

func parseGoModModulePath(content string) (string, error) {
	for _, rawLine := range strings.Split(content, "\n") {
		line := stripGoModComment(rawLine)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "module") {
			continue
		}
		rest := line[len("module"):]
		if len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			return "", fmt.Errorf("empty module directive")
		}
		if rest[0] == '"' || rest[0] == '`' {
			unq, err := strconv.Unquote(rest)
			if err != nil {
				return "", fmt.Errorf("invalid quoted module path %q: %w", rest, err)
			}
			if unq == "" {
				return "", fmt.Errorf("empty quoted module path")
			}
			return unq, nil
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return "", fmt.Errorf("empty module path")
		}
		return fields[0], nil
	}
	return "", fmt.Errorf("go.mod missing module directive")
}

func stripGoModComment(line string) string {
	inDouble := false
	inBacktick := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				return line[:i]
			}
		}
	}
	return line
}

func readModulePath(t *testing.T, root string) string {
	t.Helper()
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Path}}")
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -m failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	modPath := strings.TrimSpace(stdout.String())
	if modPath == "" {
		t.Fatal("go list -m returned empty module path")
	}
	return modPath
}

func walkAllGoFiles(dir string) ([]string, error) {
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
		if strings.HasSuffix(p, ".go") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func checkPackageDAG(
	root, modPath string,
	prodAllowed, testAllowed map[string]map[string]bool,
	stdlibOnlyProd map[string]bool,
	noExternalProd map[string]bool,
	stdlib map[string]string,
) ([]string, map[string]bool, error) {
	files, err := walkAllGoFiles(root)
	if err != nil {
		return nil, nil, err
	}
	fset := token.NewFileSet()
	var violations []string
	seenProd := make(map[string]bool)
	for _, filePath := range files {
		relDir, err := filepath.Rel(root, filepath.Dir(filePath))
		if err != nil {
			return nil, nil, err
		}
		pkgRel := filepath.ToSlash(relDir)
		isTest := strings.HasSuffix(filePath, "_test.go")

		_, paths, dotViolations, err := parseFileAndCheckDotImports(fset, filePath)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %s: %w", filePath, err)
		}
		violations = append(violations, dotViolations...)

		rules := prodAllowed
		if isTest {
			rules = testAllowed
		} else {
			seenProd[pkgRel] = true
		}
		allowed, knownPkg := rules[pkgRel]
		if !knownPkg {
			violations = append(violations, fmt.Sprintf("%s: unexpected package directory %q not declared in DAG", filePath, pkgRel))
			continue
		}

		for _, impPath := range paths {
			if !isTest && stdlibOnlyProd[pkgRel] {
				if _, ok := stdlib[impPath]; !ok {
					violations = append(violations, fmt.Sprintf("%s: package %q must import stdlib only, found %q", filePath, pkgRel, impPath))
					continue
				}
			}
			if impPath == modPath || strings.HasPrefix(impPath, modPath+"/") {
				target := "."
				if impPath != modPath {
					target = strings.TrimPrefix(impPath, modPath+"/")
				}
				if !allowed[target] {
					kind := "prod"
					if isTest {
						kind = "test"
					}
					violations = append(violations, fmt.Sprintf("%s: forbidden %s DAG edge %q -> %q", filePath, kind, pkgRel, target))
				}
				continue
			}
			if !isTest && noExternalProd[pkgRel] {
				if _, ok := stdlib[impPath]; !ok {
					violations = append(violations, fmt.Sprintf("%s: package %q must not import external package %q", filePath, pkgRel, impPath))
				}
			}
		}
	}
	return violations, seenProd, nil
}

// TestPackageDAG enforces the exact directed production and test-only package
// dependency graph across the repository:
//
//	Prod:
//	  . (main)             -> internal/provider
//	  internal/provider    -> {internal/client, internal/drivecore}
//	  internal/client      -> stdlib + internal/drivecore only
//	  cmd/unifidrive-probe -> stdlib + internal/client only
//	  internal/drivecore   -> stdlib only
//	  internal/testnas     -> stdlib only
//
//	Test:
//	  {client, provider, probe} tests may additionally import internal/testnas.
func TestPackageDAG(t *testing.T) {
	root := repoRoot(t)
	modPath := readModulePath(t, root)
	stdlib := loadStdlibPackages(t)

	prodAllowed := map[string]map[string]bool{
		".":                    {"internal/provider": true},
		"internal/provider":    {"internal/client": true, "internal/drivecore": true},
		"internal/client":      {"internal/drivecore": true},
		"cmd/unifidrive-probe": {"internal/client": true},
		"internal/drivecore":   {},
		"internal/testnas":     {},
	}
	testAllowed := map[string]map[string]bool{
		".":                    {"internal/provider": true},
		"internal":             {},
		"internal/provider":    {"internal/provider": true, "internal/client": true, "internal/drivecore": true, "internal/testnas": true},
		"internal/client":      {"internal/client": true, "internal/drivecore": true, "internal/testnas": true},
		"cmd/unifidrive-probe": {"cmd/unifidrive-probe": true, "internal/client": true, "internal/testnas": true},
		"internal/drivecore":   {"internal/drivecore": true},
		"internal/testnas":     {"internal/testnas": true},
	}
	stdlibOnlyProd := map[string]bool{
		"internal/drivecore": true,
		"internal/testnas":   true,
	}
	noExternalProd := map[string]bool{
		"internal/client":      true,
		"cmd/unifidrive-probe": true,
	}

	violations, seenProd, err := checkPackageDAG(root, modPath, prodAllowed, testAllowed, stdlibOnlyProd, noExternalProd, stdlib)
	if err != nil {
		t.Fatal(err)
	}
	for expectedPkg := range prodAllowed {
		if !seenProd[expectedPkg] {
			t.Errorf("expected production package %q was not discovered during DAG walk", expectedPkg)
		}
	}
	for _, v := range violations {
		t.Error(v)
	}
}

func checkAllowlistedImports(files []string, allowed map[string]bool, label string) ([]string, error) {
	fset := token.NewFileSet()
	var violations []string
	for _, filePath := range files {
		_, paths, dotViolations, err := parseFileAndCheckDotImports(fset, filePath)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", filePath, err)
		}
		violations = append(violations, dotViolations...)
		for _, impPath := range paths {
			if !allowed[impPath] {
				violations = append(violations, fmt.Sprintf("%s: import %q is outside the %s allowlist", filePath, impPath, label))
			}
		}
	}
	return violations, nil
}

var driveCoreStdlibAllowlist = map[string]bool{
	"cmp":           true,
	"crypto/sha256": true,
	"encoding/hex":  true,
	"encoding/json": true,
	"errors":        true,
	"fmt":           true,
	"math":          true,
	"slices":        true,
	"sort":          true,
	"strconv":       true,
	"strings":       true,
	"unicode":       true,
}

var pureFileStdlibAllowlist = map[string]bool{
	"bytes":         true,
	"cmp":           true,
	"crypto/sha256": true,
	"encoding/hex":  true,
	"encoding/json": true,
	"errors":        true,
	"fmt":           true,
	"math":          true,
	"net/netip":     true,
	"regexp":        true,
	"slices":        true,
	"sort":          true,
	"strconv":       true,
	"strings":       true,
	"unicode":       true,
	"unicode/utf8":  true,
}

// TestDriveCoreImports enforces the strict closed stdlib allowlist on
// non-test internal/drivecore/*.go (zero net/http, os, sync, time, reflect,
// tfsdk, or sibling internal packages).
func TestDriveCoreImports(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "drivecore")
	files := walkProdGoFiles(t, dir)
	if len(files) == 0 {
		t.Fatalf("expected production Go files in %s", dir)
	}

	violations, err := checkAllowlistedImports(files, driveCoreStdlibAllowlist, "closed drivecore stdlib")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestPureFiles verifies that designated pure files (internal/client/redact.go
// and internal/drivecore/*.go) import strictly pure stdlib packages with zero
// I/O, networking, synchronization, clock, reflection, Terraform SDK, or
// sibling internal dependencies.
func TestPureFiles(t *testing.T) {
	root := repoRoot(t)
	redactFile := filepath.Join(root, "internal", "client", "redact.go")
	if _, err := os.Stat(redactFile); err != nil {
		t.Fatalf("expected pure file %s: %v", redactFile, err)
	}
	driveCoreFiles := walkProdGoFiles(t, filepath.Join(root, "internal", "drivecore"))
	if len(driveCoreFiles) == 0 {
		t.Fatal("expected production Go files in internal/drivecore")
	}

	files := make([]string, 0, 1+len(driveCoreFiles))
	files = append(files, redactFile)
	files = append(files, driveCoreFiles...)

	violations, err := checkAllowlistedImports(files, pureFileStdlibAllowlist, "pure-file stdlib")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

func populateClientErrorTypes(pkg *types.Package) {
	errObj := types.NewTypeName(token.NoPos, pkg, "Error", nil)
	errNamed := types.NewNamed(errObj, types.NewStruct(nil, nil), nil)
	pkg.Scope().Insert(errObj)

	apiErrObj := types.NewTypeName(token.NoPos, pkg, "APIError", nil)
	_ = types.NewAlias(apiErrObj, errNamed)
	pkg.Scope().Insert(apiErrObj)
}

func isClientErrorNamed(t types.Type, clientPkgPath string) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	return named.Obj().Pkg().Path() == clientPkgPath && named.Obj().Name() == "Error"
}

func isConstStringExpr(expr ast.Expr, info *types.Info) (string, bool) {
	tv, ok := info.Types[expr]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// visitTopLevelConstStrings invokes fn for each outermost constant string
// expression in f (evaluating string literals AND constant concatenations via
// go/types), skipping import paths and same-package const identifier uses to
// avoid duplicate reporting.
func visitTopLevelConstStrings(f *ast.File, pkg *types.Package, info *types.Info, fn func(ast.Expr, string)) {
	importPaths := make(map[*ast.BasicLit]bool, len(f.Imports))
	for _, imp := range f.Imports {
		importPaths[imp.Path] = true
	}

	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			return false
		}
		var parent ast.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		stack = append(stack, n)

		expr, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		if lit, isLit := expr.(*ast.BasicLit); isLit && importPaths[lit] {
			return true
		}
		if parentExpr, ok := parent.(ast.Expr); ok {
			if _, parentIsConst := isConstStringExpr(parentExpr, info); parentIsConst {
				return true
			}
		}
		if ident, isIdent := expr.(*ast.Ident); isIdent {
			if cObj, ok := info.Uses[ident].(*types.Const); ok && cObj.Pkg() == pkg {
				return true
			}
		}
		if val, ok := isConstStringExpr(expr, info); ok {
			fn(expr, val)
		}
		return true
	})
}

func checkProviderBoundaries(files []string, clientPkgPath string, knownNames map[string]string) ([]string, error) {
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
			f, paths, dotViolations, err := parseFileAndCheckDotImports(fset, filePath)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", filePath, err)
			}
			violations = append(violations, dotViolations...)
			for _, impPath := range paths {
				if impPath == "reflect" {
					violations = append(violations, fmt.Sprintf("%s: reflect import is forbidden in internal/provider production code", filePath))
				}
			}
			parsed = append(parsed, f)
		}

		info := &types.Info{
			Types: make(map[ast.Expr]types.TypeAndValue),
			Uses:  make(map[*ast.Ident]types.Object),
		}
		conf := types.Config{
			Importer: &stubPackageImporter{
				known: knownNames,
				cache: make(map[string]*types.Package),
				extraTypes: map[string]func(*types.Package){
					clientPkgPath: populateClientErrorTypes,
				},
			},
			Error: func(error) {},
		}
		pkg, _ := conf.Check(dir, fset, parsed, info)

		for _, f := range parsed {
			visitTopLevelConstStrings(f, pkg, info, func(expr ast.Expr, val string) {
				if strings.Contains(val, "/proxy/") {
					violations = append(violations, fmt.Sprintf("%s: raw NAS /proxy/ path constant %q is forbidden in internal/provider (use internal/client endpoint helpers)",
						fset.Position(expr.Pos()), val))
				}
			})

			ast.Inspect(f, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CompositeLit:
					if tv, ok := info.Types[node]; ok && tv.Type != nil {
						t := tv.Type
						if ptr, isPtr := types.Unalias(t).(*types.Pointer); isPtr {
							t = ptr.Elem()
						}
						if isClientErrorNamed(t, clientPkgPath) {
							violations = append(violations, fmt.Sprintf("%s: constructing client.Error (%s) in internal/provider is forbidden",
								fset.Position(node.Pos()), tv.Type))
						}
					}
				case *ast.CallExpr:
					fnIdent, ok := node.Fun.(*ast.Ident)
					if ok && fnIdent.Name == "new" && len(node.Args) == 1 {
						if _, isBuiltin := info.Uses[fnIdent].(*types.Builtin); isBuiltin {
							if tv, ok := info.Types[node]; ok && tv.Type != nil {
								if ptr, isPtr := types.Unalias(tv.Type).(*types.Pointer); isPtr && isClientErrorNamed(ptr.Elem(), clientPkgPath) {
									violations = append(violations, fmt.Sprintf("%s: constructing new(client.Error) in internal/provider is forbidden",
										fset.Position(node.Pos())))
								}
							}
						}
					}
				case *ast.ValueSpec:
					// Flag zero-value construction (`var e client.Error` or alias `var e E`),
					// while permitting explicitly initialized copies (`var copyErr client.Error = *ce`)
					// and pointer declarations (`var ce *client.Error` for errors.As).
					if len(node.Values) == 0 && node.Type != nil {
						if tv, ok := info.Types[node.Type]; ok && isClientErrorNamed(tv.Type, clientPkgPath) {
							violations = append(violations, fmt.Sprintf("%s: zero-value declaration of client.Error (%s) in internal/provider is forbidden (use *client.Error with errors.As)",
								fset.Position(node.Pos()), tv.Type))
						}
					}
				}
				return true
			})
		}
	}
	return violations, nil
}

// TestProviderBoundaries bans reflect imports, raw /proxy/ path constants, and
// provider-constructed client.Error/client.APIError values (including through
// type aliases, elided composite literals, new(), and zero-value vars) in
// non-test internal/provider/*.go.
func TestProviderBoundaries(t *testing.T) {
	root := repoRoot(t)
	modPath := readModulePath(t, root)
	dir := filepath.Join(root, "internal", "provider")
	files := walkProdGoFiles(t, dir)
	if len(files) == 0 {
		t.Fatalf("expected production Go files in %s", dir)
	}

	known := make(map[string]string)
	for k, v := range loadStdlibPackages(t) {
		known[k] = v
	}
	for k, v := range loadModulePackageNames(t, root) {
		known[k] = v
	}

	violations, err := checkProviderBoundaries(files, modPath+"/internal/client", known)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func containsWordFold(s, word string) bool {
	lower := strings.ToLower(s)
	target := strings.ToLower(word)
	offset := 0
	for {
		idx := strings.Index(lower[offset:], target)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(target)
		beforeOK := true
		if start > 0 {
			r, _ := utf8.DecodeLastRuneInString(lower[:start])
			beforeOK = !isWordRune(r)
		}
		afterOK := true
		if end < len(lower) {
			r, _ := utf8.DecodeRuneInString(lower[end:])
			afterOK = !isWordRune(r)
		}
		if beforeOK && afterOK {
			return true
		}
		offset = start + len(target)
	}
}

func findForbiddenTerraformTerms(val string) []string {
	var hits []string
	if containsWordFold(val, "tofu") {
		hits = append(hits, "tofu")
	}
	if containsWordFold(val, "terraform") {
		hits = append(hits, "terraform")
	}
	if strings.Contains(strings.ToLower(val), "unifidrive_") {
		hits = append(hits, "unifidrive_")
	}
	return hits
}

func checkNoTerraformVocabulary(files []string, knownNames map[string]string) ([]string, error) {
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
			Types: make(map[ast.Expr]types.TypeAndValue),
			Uses:  make(map[*ast.Ident]types.Object),
		}
		conf := types.Config{
			Importer: &stubPackageImporter{
				known: knownNames,
				cache: make(map[string]*types.Package),
			},
			Error: func(error) {},
		}
		pkg, _ := conf.Check(dir, fset, parsed, info)

		for _, f := range parsed {
			visitTopLevelConstStrings(f, pkg, info, func(expr ast.Expr, val string) {
				for _, term := range findForbiddenTerraformTerms(val) {
					violations = append(violations, fmt.Sprintf("%s: forbidden Terraform/OpenTofu/env vocabulary %q in constant %q",
						fset.Position(expr.Pos()), term, val))
				}
			})
		}
	}
	return violations, nil
}

// TestNoTerraformVocabulary bans Terraform/OpenTofu/HCL/env vocabulary
// (case-insensitive word-boundary "tofu"/"terraform" and "UNIFIDRIVE_"/
// "unifidrive_", including evaluated constant concatenations) in non-test
// internal/drivecore and internal/client production files.
func TestNoTerraformVocabulary(t *testing.T) {
	root := repoRoot(t)
	var files []string
	files = append(files, walkProdGoFiles(t, filepath.Join(root, "internal", "drivecore"))...)
	files = append(files, walkProdGoFiles(t, filepath.Join(root, "internal", "client"))...)
	if len(files) == 0 {
		t.Fatal("expected production Go files in internal/drivecore and internal/client")
	}

	known := make(map[string]string)
	for k, v := range loadStdlibPackages(t) {
		known[k] = v
	}
	for k, v := range loadModulePackageNames(t, root) {
		known[k] = v
	}

	violations, err := checkNoTerraformVocabulary(files, known)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

func TestParseGoModModulePath(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
		wantErr bool
	}{
		{
			name:    "plain",
			content: "module example.com/mod\n\ngo 1.26\n",
			want:    "example.com/mod",
		},
		{
			name:    "trailing_comment",
			content: "module example.com/mod // primary module\n\ngo 1.26\n",
			want:    "example.com/mod",
		},
		{
			name:    "double_quoted",
			content: "module \"example.com/mod\"\n\ngo 1.26\n",
			want:    "example.com/mod",
		},
		{
			name:    "double_quoted_with_comment",
			content: "module \"example.com/mod\" // quoted path\n\ngo 1.26\n",
			want:    "example.com/mod",
		},
		{
			name:    "backtick_quoted_with_comment",
			content: "module `example.com/mod` // raw path\n",
			want:    "example.com/mod",
		},
		{
			name:    "comment_before_module",
			content: "// module fake.example/commented\nmodule real.example/mod\n",
			want:    "real.example/mod",
		},
		{
			name:    "missing_module",
			content: "go 1.26\n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseGoModModulePath(tc.content)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("parseGoModModulePath = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPackageDAGPositiveAndNegative(t *testing.T) {
	stdlib := loadStdlibPackages(t)
	const mod = "example.com/mod"
	prodAllowed := map[string]map[string]bool{
		".":                    {"internal/provider": true},
		"internal/provider":    {"internal/client": true, "internal/drivecore": true},
		"internal/client":      {"internal/drivecore": true},
		"cmd/unifidrive-probe": {"internal/client": true},
		"internal/drivecore":   {},
		"internal/testnas":     {},
	}
	testAllowed := map[string]map[string]bool{
		"internal/provider":    {"internal/provider": true, "internal/client": true, "internal/drivecore": true, "internal/testnas": true},
		"internal/client":      {"internal/client": true, "internal/drivecore": true, "internal/testnas": true},
		"cmd/unifidrive-probe": {"cmd/unifidrive-probe": true, "internal/client": true, "internal/testnas": true},
		"internal/drivecore":   {"internal/drivecore": true},
		"internal/testnas":     {"internal/testnas": true},
	}
	stdlibOnly := map[string]bool{"internal/drivecore": true, "internal/testnas": true}
	noExternal := map[string]bool{"internal/client": true, "cmd/unifidrive-probe": true}

	t.Run("valid_dag_passes", func(t *testing.T) {
		root := t.TempDir()
		write := func(rel, src string) {
			t.Helper()
			full := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("go.mod", "module \""+mod+"\" // quoted with comment\n\ngo 1.26\n")
		write("internal/drivecore/core.go", "package drivecore\nimport \"strings\"\nvar _ = strings.TrimSpace\n")
		write("internal/client/client.go", "package client\nimport _ \""+mod+"/internal/drivecore\"\n")
		write("cmd/unifidrive-probe/main.go", "package main\nimport (\n\t\"fmt\"\n\t_ \""+mod+"/internal/client\"\n)\nvar _ = fmt.Println\n")
		write("internal/provider/provider.go", "package provider\nimport (\n\t_ \""+mod+"/internal/client\"\n\t_ \""+mod+"/internal/drivecore\"\n)\n")
		write("internal/provider/provider_test.go", "package provider\nimport _ \""+mod+"/internal/testnas\"\n")

		modBytes, err := os.ReadFile(filepath.Join(root, "go.mod"))
		if err != nil {
			t.Fatal(err)
		}
		parsedMod, err := parseGoModModulePath(string(modBytes))
		if err != nil {
			t.Fatal(err)
		}
		violations, seenProd, err := checkPackageDAG(root, parsedMod, prodAllowed, testAllowed, stdlibOnly, noExternal, stdlib)
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected 0 violations, got %v", violations)
		}
		if !seenProd["internal/drivecore"] || !seenProd["internal/client"] || !seenProd["internal/provider"] || !seenProd["cmd/unifidrive-probe"] {
			t.Fatalf("expected core packages in seenProd, got %v", seenProd)
		}
	})

	t.Run("reverse_edges_prod_testnas_and_probe_external_import_rejected", func(t *testing.T) {
		root := t.TempDir()
		write := func(rel, src string) {
			t.Helper()
			full := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("go.mod", "module "+mod+"\n\ngo 1.26\n")
		write("internal/drivecore/bad.go", "package drivecore\nimport _ \""+mod+"/internal/client\"\n")
		write("internal/client/bad.go", "package client\nimport _ \""+mod+"/internal/provider\"\n")
		write("internal/provider/bad.go", "package provider\nimport _ \""+mod+"/internal/testnas\"\n")
		write("cmd/unifidrive-probe/bad.go", "package main\nimport _ \"example.org/thirdparty/pkg\"\n")

		violations, _, err := checkPackageDAG(root, mod, prodAllowed, testAllowed, stdlibOnly, noExternal, stdlib)
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 4 {
			t.Fatalf("expected 4 DAG violations, got %d: %v", len(violations), violations)
		}
	})
}

func TestDriveCoreImportsPositiveAndNegative(t *testing.T) {
	t.Run("allowlisted_imports_pass", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "good.go")
		src := `package drivecore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

var _ = []any{sha256.New, hex.EncodeToString, json.Marshal, errors.New, fmt.Sprint, math.MaxInt64, sort.Strings, strconv.Atoi, strings.TrimSpace, unicode.IsSpace}
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkAllowlistedImports([]string{f}, driveCoreStdlibAllowlist, "closed drivecore stdlib")
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected 0 violations, got %v", violations)
		}
	})

	t.Run("disallowed_stdlib_and_dot_import_rejected", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "bad.go")
		src := `package drivecore

import (
	. "strings"
	_ "net/http"
	_ "os"
	_ "sync"
	_ "time"
)

var _ = TrimSpace
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkAllowlistedImports([]string{f}, driveCoreStdlibAllowlist, "closed drivecore stdlib")
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 5 {
			t.Fatalf("expected 5 violations (1 dot-import + 4 banned imports), got %d: %v", len(violations), violations)
		}
	})
}

func TestPureFilesPositiveAndNegative(t *testing.T) {
	t.Run("pure_stdlib_imports_pass", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "redact.go")
		src := `package client

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

var _ = []any{bytes.TrimSpace, json.Marshal, netip.ParseAddr, regexp.MustCompile, strings.TrimSpace, unicode.IsSpace}
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkAllowlistedImports([]string{f}, pureFileStdlibAllowlist, "pure-file stdlib")
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected 0 violations, got %v", violations)
		}
	})

	t.Run("impure_stdlib_and_internal_imports_rejected", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "redact_bad.go")
		src := `package client

import (
	. "strings"
	_ "net/http"
	_ "os"
	_ "reflect"
	_ "sync"
	_ "time"
	_ "github.com/hashicorp/terraform-plugin-framework/tfsdk"
	_ "github.com/henriquebastos/terraform-provider-unifidrive/internal/provider"
	_ "github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

var _ = TrimSpace
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkAllowlistedImports([]string{f}, pureFileStdlibAllowlist, "pure-file stdlib")
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 9 {
			t.Fatalf("expected 9 violations (1 dot-import + 8 banned imports), got %d: %v", len(violations), violations)
		}
	})
}

func TestProviderBoundariesPositiveAndNegative(t *testing.T) {
	const clientPath = "example.com/mod/internal/client"
	known := make(map[string]string)
	for k, v := range loadStdlibPackages(t) {
		known[k] = v
	}
	known[clientPath] = "client"

	t.Run("reading_client_error_pointer_typed_copy_and_shadowed_local_allowed", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "good.go")
		src := `package provider

import (
	"errors"
	cli "example.com/mod/internal/client"
)

type Error struct{}

func ok(err error) bool {
	var ce *cli.Error
	if errors.As(err, &ce) && ce != nil {
		var copied cli.Error = *ce
		_ = copied
		return true
	}
	_ = Error{}
	return false
}
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkProviderBoundaries([]string{f}, clientPath, known)
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected 0 violations, got %v", violations)
		}
	})

	t.Run("aliases_elided_lits_const_concat_proxy_and_construction_rejected", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "bad.go")
		src := `package provider

import (
	"reflect"
	cli "example.com/mod/internal/client"
)

type errAlias = cli.Error
type nestedAlias = errAlias

const pPrefix = "/pro"

func bad() {
	_ = reflect.TypeOf(0)
	_ = "/proxy/drive/api/v1/shared"
	_ = pPrefix + "xy/users/api/v2/users"
	_ = &cli.Error{}
	_ = cli.APIError{}
	_ = &errAlias{}
	_ = []*cli.Error{{}}
	_ = []nestedAlias{{}}
	_ = new(nestedAlias)
	var v errAlias
	_ = v
}
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkProviderBoundaries([]string{f}, clientPath, known)
		if err != nil {
			t.Fatal(err)
		}
		// Expected 10 violations:
		// 1. reflect import
		// 2. literal "/proxy/..."
		// 3. const concat pPrefix + "xy/..."
		// 4. &cli.Error{}
		// 5. cli.APIError{}
		// 6. &errAlias{}
		// 7. []*cli.Error{{}} (elided inner {})
		// 8. []nestedAlias{{}} (elided inner {})
		// 9. new(nestedAlias)
		// 10. var v errAlias
		if len(violations) != 10 {
			t.Fatalf("expected 10 violations, got %d: %v", len(violations), violations)
		}
	})
}

func TestNoTerraformVocabularyPositiveAndNegative(t *testing.T) {
	stdlib := loadStdlibPackages(t)

	t.Run("import_path_with_terraform_allowed_clean_constants_pass", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "good.go")
		src := `package client

import _ "github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"

const msg = "unifidrive: missing URL"
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkNoTerraformVocabulary([]string{f}, stdlib)
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected 0 violations, got %v", violations)
		}
	})

	t.Run("word_boundaries_case_variants_and_const_concat_rejected", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "bad.go")
		src := `package client

const (
	a       = "terraform"
	b       = "tofu\tplan"
	c       = "Terraform failed"
	d       = "ter" + "raform"
	envPref = "UNIFI"
	e       = envPref + "DRIVE_URL"
	f       = "use unifidrive_shared_drive"
)
`
		if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		violations, err := checkNoTerraformVocabulary([]string{f}, stdlib)
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 6 {
			t.Fatalf("expected 6 vocabulary violations, got %d: %v", len(violations), violations)
		}
	})
}
