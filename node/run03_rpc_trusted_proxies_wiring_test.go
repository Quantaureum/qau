// Quantaureum Node source, version 1.0.0.
package node

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"strings"
	"testing"
)

// Finding: rpc.server-context-clientip-ignores-trusted-proxies.
// initRPC resolves rpcTrustedProxies / QAU_RPC_TRUSTED_PROXIES after NewServer
// and injects them into the auth manager and rate limiter. It must also inject
// the same resolved list into the rpc.Server so request context client IPs do
// not collapse onto the reverse proxy address.
func TestRun03NodeRPCWiresServerTrustedProxies(t *testing.T) {
	src, err := os.ReadFile("node.go")
	if err != nil {
		t.Fatalf("read node.go: %v", err)
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "node.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse node.go: %v", err)
	}

	var initBody *ast.BlockStmt
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "initRPC" || fn.Body == nil {
			continue
		}
		if fn.Recv != nil && len(fn.Recv.List) == 1 {
			if star, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok {
				if id, ok := star.X.(*ast.Ident); ok && id.Name == "Node" {
					initBody = fn.Body
					break
				}
			}
		}
	}
	if initBody == nil {
		t.Fatal("could not locate (*Node).initRPC body in node.go")
	}

	wired := false
	ast.Inspect(initBody, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "SetTrustedProxies" {
			return true
		}
		recv, ok := sel.X.(*ast.SelectorExpr)
		if !ok || recv.Sel.Name != "rpcServer" {
			return true
		}
		if id, ok := recv.X.(*ast.Ident); !ok || id.Name != "n" {
			return true
		}
		var arg bytes.Buffer
		if err := printer.Fprint(&arg, fset, call.Args[0]); err != nil {
			t.Fatalf("render SetTrustedProxies argument: %v", err)
		}
		gotArg := strings.TrimSpace(arg.String())
		if gotArg != "trustedProxies" {
			t.Fatalf("n.rpcServer.SetTrustedProxies called with %q, want resolved trustedProxies from resolveRPCTrustedProxies", gotArg)
		}
		wired = true
		return true
	})

	if !wired {
		t.Fatal("(*Node).initRPC never calls n.rpcServer.SetTrustedProxies — resolved trusted proxies are not wired into Server context client-IP attribution")
	}

	// Ensure SetTrustedProxies is wired in the same function scope where
	// resolveRPCTrustedProxies is invoked (not raw unvalidated config).
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, initBody); err != nil {
		t.Fatalf("render initRPC: %v", err)
	}
	if !strings.Contains(buf.String(), "resolveRPCTrustedProxies") {
		t.Fatal("initRPC does not call resolveRPCTrustedProxies")
	}
}
