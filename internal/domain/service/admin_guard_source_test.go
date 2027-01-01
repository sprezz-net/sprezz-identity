package service_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// This file reads the source of the service package for the guard on the use cases of the administration (admin_guard_test.go holds
// the rules and admin_guard_ports_test.go the ports). The guard exists because the audit trail is only as good as the weakest use
// case: a method that changes something and forgets to say who did it, or to record it, is a hole that nothing else notices. The
// source is read by name and over the whole package, so a method that reaches a sink on only one path passes: the tests of each
// change look at the paths. What the guard catches is the method that has none.

// funcInfo is a function of the service package: who it belongs to and what it calls, by name.
type funcInfo struct {
	recv, name string
	calls      []string
}

// parseServiceSource reads the non-test files of the package the test runs in.
func parseServiceSource(t *testing.T) []funcInfo {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	var files []*ast.File
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		file, parseErr := parser.ParseFile(fset, path, src, 0)
		require.NoError(t, parseErr)
		files = append(files, file)
	}
	require.NotEmpty(t, files, "the source of the service package was not found")
	return readFuncs(files)
}

// readFuncs lists the functions of the files, with the names they call. The calls of a closure count for the function it is in.
func readFuncs(files []*ast.File) []funcInfo {
	var out []funcInfo
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			info := funcInfo{name: fn.Name.Name}
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				info.recv = receiverName(fn.Recv.List[0].Type)
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, isCall := n.(*ast.CallExpr); isCall {
					info.calls = append(info.calls, calledName(call))
				}
				return true
			})
			out = append(out, info)
		}
	}
	return out
}

func calledName(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

func receiverName(expr ast.Expr) string {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// reaches reports whether the method of the service calls one of the targets, directly or through what it calls. What it calls is
// followed by name, but only into the methods of the same service and the functions of the package (see below), so a method does not
// borrow the checks of another service it delegates to. A helper that two services share still lends its calls to both, which errs
// towards passing: the tests of each change are what look at the paths.
func reaches(funcs []funcInfo, recv, name string, targets []string) bool {
	visited := map[string]bool{}
	var queue []funcInfo
	for _, f := range funcs {
		if f.recv == recv && f.name == name {
			queue = append(queue, f)
		}
	}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		for _, call := range f.calls {
			if slices.Contains(targets, call) {
				return true
			}
			if call == "" || visited[call] {
				continue
			}
			visited[call] = true
			for _, next := range funcs {
				// Only what this service itself can call: its own methods and the functions of the package. A call on another object
				// (s.tenants.DeleteTenant) is the method of another type that happens to share a name, and following it would let a
				// method borrow the checks of the service it delegates to.
				if next.name == call && (next.recv == recv || next.recv == "") {
					queue = append(queue, next)
				}
			}
		}
	}
	return false
}
