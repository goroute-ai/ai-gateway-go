package gateway_test

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublicAPISurfaceHasNoInternalTypeLeaks(t *testing.T) {
	t.Parallel()

	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok, "runtime.Caller failed")
	pkgDir := filepath.Dir(thisFile)

	entries, err := filepath.Glob(filepath.Join(pkgDir, "*.go"))
	require.NoError(t, err)
	require.NotEmpty(t, entries)

	fset := token.NewFileSet()
	var violations []string

	for _, filePath := range entries {
		base := filepath.Base(filePath)
		if strings.HasSuffix(base, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(fset, filePath, nil, parser.ParseComments)
		require.NoError(t, err, "parse %s", base)

		internalAliases := collectInternalImportAliases(file)

		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv != nil && !receiverTypeIsExported(d.Recv) {
					continue
				}
				owner := base + ":" + d.Name.Name
				checkDocForInternal(d.Doc, owner, &violations)
				checkFieldListForInternal(d.Type.TypeParams, internalAliases, owner, &violations)
				checkFieldListForInternal(d.Type.Params, internalAliases, owner, &violations)
				checkFieldListForInternal(d.Type.Results, internalAliases, owner, &violations)

			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						owner := base + ":type " + s.Name.Name
						checkDocForInternal(d.Doc, owner, &violations)
						checkDocForInternal(s.Doc, owner, &violations)
						checkFieldListForInternal(s.TypeParams, internalAliases, owner, &violations)
						checkExportedTypeExpr(s.Type, internalAliases, owner, &violations)

					case *ast.ValueSpec:
						exported := false
						for _, name := range s.Names {
							if name.IsExported() {
								exported = true
								break
							}
						}
						if !exported {
							continue
						}
						owner := base + ":" + s.Names[0].Name
						checkDocForInternal(d.Doc, owner, &violations)
						checkDocForInternal(s.Doc, owner, &violations)
						checkExprForInternal(s.Type, internalAliases, owner, &violations)
						for _, v := range s.Values {
							checkExprForInternal(v, internalAliases, owner, &violations)
						}
					}
				}
			}
		}
	}

	assert.Empty(t, violations, "exported pkg/gateway API must not reference internal/ packages:\n%s", strings.Join(violations, "\n"))
}

func collectInternalImportAliases(file *ast.File) map[string]string {
	aliases := make(map[string]string)
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if !strings.Contains(importPath, "/internal/") && !strings.HasSuffix(importPath, "/internal") {
			continue
		}
		alias := path.Base(importPath)
		if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		}
		aliases[alias] = importPath
	}
	return aliases
}

func receiverTypeIsExported(recv *ast.FieldList) bool {
	if recv == nil || len(recv.List) == 0 {
		return false
	}
	expr := recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if idx, ok := expr.(*ast.IndexExpr); ok {
		expr = idx.X
	}
	if idxList, ok := expr.(*ast.IndexListExpr); ok {
		expr = idxList.X
	}
	ident, ok := expr.(*ast.Ident)
	return ok && ident.IsExported()
}

func checkDocForInternal(doc *ast.CommentGroup, owner string, violations *[]string) {
	if doc == nil {
		return
	}
	if strings.Contains(doc.Text(), "internal/") {
		*violations = append(*violations, owner+" doc comment references internal/")
	}
}

func checkFieldListForInternal(fields *ast.FieldList, internalAliases map[string]string, owner string, violations *[]string) {
	if fields == nil {
		return
	}
	for _, f := range fields.List {
		checkExprForInternal(f.Type, internalAliases, owner, violations)
	}
}

func checkExportedTypeExpr(expr ast.Expr, internalAliases map[string]string, owner string, violations *[]string) {
	if expr == nil {
		return
	}
	switch t := expr.(type) {
	case *ast.StructType:
		if t.Fields == nil {
			return
		}
		for _, field := range t.Fields.List {
			if len(field.Names) == 0 {
				// Embedded field: check if exported or qualified selector.
				checkExprForInternal(field.Type, internalAliases, owner, violations)
				continue
			}
			for _, name := range field.Names {
				if name.IsExported() {
					fieldOwner := owner + "." + name.Name
					checkDocForInternal(field.Doc, fieldOwner, violations)
					checkExprForInternal(field.Type, internalAliases, fieldOwner, violations)
				}
			}
		}
	case *ast.InterfaceType:
		if t.Methods == nil {
			return
		}
		for _, method := range t.Methods.List {
			if len(method.Names) == 0 {
				checkExprForInternal(method.Type, internalAliases, owner, violations)
				continue
			}
			for _, name := range method.Names {
				if name.IsExported() {
					checkExprForInternal(method.Type, internalAliases, owner+"."+name.Name, violations)
				}
			}
		}
	default:
		checkExprForInternal(expr, internalAliases, owner, violations)
	}
}

func checkExprForInternal(expr ast.Expr, internalAliases map[string]string, owner string, violations *[]string) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if importPath, leaked := internalAliases[ident.Name]; leaked {
			*violations = append(*violations, owner+" references "+ident.Name+"."+sel.Sel.Name+" ("+importPath+")")
		}
		return true
	})
}

func TestPurePublicA2AMCPAndCustomRequestOption(t *testing.T) {
	t.Parallel()

	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/chat/completions":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&capturedBody))
			_, _ = w.Write([]byte(`{
				"id": "chatcmpl_pub_1",
				"object": "chat.completion",
				"created": 1730000100,
				"model": "fast-model",
				"choices": [{
					"index": 0,
					"message": {"role": "assistant", "content": "ok", "reasoning_content": "thought"},
					"finish_reason": "stop"
				}],
				"usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18, "reasoning_tokens": 3}
			}`))
		case "/mcp/docs":
			var rpcReq map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&rpcReq))
			params, _ := rpcReq["params"].(map[string]any)
			if params["name"] == "fail_tool" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad tool arguments","data":{"field":"query"}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"docs result"}]}}`))
		case "/a2a/v1/agents/researcher":
			var a2aReq map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&a2aReq))
			_, _ = w.Write([]byte(`{
				"task": {
					"id": "task_42",
					"contextId": "ctx_7",
					"status": {
						"state": "TASK_STATE_COMPLETED",
						"message": {
							"messageId": "msg_reply",
							"role": "ROLE_AGENT",
							"parts": [{"text": "a2a summary"}]
						}
					},
					"artifacts": [{
						"artifactId": "art_1",
						"name": "report",
						"parts": [{"data": {"score": 99}}]
					}]
				}
			}`))
		case "/a2a/v1/agents/researcher/tasks/task_42":
			_, _ = w.Write([]byte(`{
				"id": "task_42",
				"contextId": "ctx_7",
				"status": {"state": "TASK_STATE_WORKING"}
			}`))
		case "/a2a/v1/agents/researcher/tasks/task_42:cancel":
			_, _ = w.Write([]byte(`{
				"id": "task_42",
				"contextId": "ctx_7",
				"status": {"state": "TASK_STATE_CANCELED"}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := gateway.NewClient(srv.URL, "sk-gw-pure-public")
	ctx := context.Background()

	// Custom RequestOption operates directly on public *gateway.ChatRequest.
	withCustomMetadata := gateway.RequestOption(func(req *gateway.ChatRequest) {
		req.User = "end-user-9"
		req.Metadata = map[string]string{"tenant_tier": "enterprise"}
	})
	chatRes, err := client.Chat(ctx, "fast-model", "hello", withCustomMetadata, gateway.WithMaxTokens(64))
	require.NoError(t, err)
	assert.Equal(t, "ok", chatRes.Content)
	assert.Equal(t, 18, chatRes.Usage.TotalTokens)
	assert.Equal(t, 3, chatRes.Usage.ReasoningTokens)
	require.Len(t, chatRes.Raw.Choices, 1)
	assert.Equal(t, "thought", chatRes.Raw.Choices[0].Message.ReasoningContent)
	assert.Equal(t, "end-user-9", capturedBody["user"])

	// Pure public MCPResponse & MCPRPCError.
	mcpRes, err := client.CallMCPTool(ctx, "docs", "search_docs", map[string]any{"q": "routing"})
	require.NoError(t, err)
	assert.Equal(t, "2.0", mcpRes.JSONRPC)
	assert.Nil(t, mcpRes.Error)
	assert.NotNil(t, mcpRes.Result)

	mcpErrRes, err := client.CallMCPTool(ctx, "docs", "fail_tool", map[string]any{})
	require.NoError(t, err)
	require.NotNil(t, mcpErrRes.Error)
	assert.Equal(t, -32602, mcpErrRes.Error.Code)
	assert.Contains(t, mcpErrRes.Error.Error(), "bad tool arguments")

	// Pure public A2A Send/Get/Cancel round-trip.
	sendRes, err := client.SendA2AMessage(ctx, "researcher", gateway.A2AMessageRequest{
		Message: &gateway.A2AMessage{
			MessageID: "msg_1",
			ContextID: "ctx_7",
			Role:      "user",
			Parts: []gateway.A2APart{
				{Text: "summarize findings"},
				{Data: map[string]any{"priority": "high"}},
			},
		},
		Metadata: map[string]any{"source": "sdk-test"},
	})
	require.NoError(t, err)
	require.NotNil(t, sendRes.Task)
	assert.Equal(t, "task_42", sendRes.Task.ID)
	assert.Equal(t, "TASK_STATE_COMPLETED", sendRes.Task.Status.State)
	require.NotNil(t, sendRes.Task.Status.Message)
	assert.Equal(t, "agent", sendRes.Task.Status.Message.Role)
	require.Len(t, sendRes.Task.Status.Message.Parts, 1)
	assert.Equal(t, "a2a summary", sendRes.Task.Status.Message.Parts[0].Text)
	require.Len(t, sendRes.Task.Artifacts, 1)
	assert.Equal(t, float64(99), sendRes.Task.Artifacts[0].Parts[0].Data["score"])

	gotTask, err := client.GetA2ATask(ctx, "researcher", "task_42")
	require.NoError(t, err)
	assert.Equal(t, "TASK_STATE_WORKING", gotTask.Status.State)

	cancelledTask, err := client.CancelA2ATask(ctx, "researcher", "task_42")
	require.NoError(t, err)
	assert.Equal(t, "TASK_STATE_CANCELED", cancelledTask.Status.State)
}

func TestClientSubpackageDependencyClosure(t *testing.T) {
	t.Parallel()

	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok, "runtime.Caller failed")
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))

	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", ".")
	cmd.Dir = filepath.Join(repoRoot, "pkg", "gateway", "client")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go list -deps . in pkg/gateway/client failed: %s", string(out))

	forbiddenSubstrings := []string{
		"internal/server",
		"internal/storage",
		"github.com/jackc/pgx",
		"github.com/redis/go-redis",
		"go.opentelemetry.io/otel/sdk",
		"github.com/goroute-ai/ai-gateway-go/internal/",
	}
	var violations []string
	for dep := range strings.SplitSeq(string(out), "\n") {
		dep = strings.TrimSpace(dep)
		if dep == "" {
			continue
		}
		for _, forbidden := range forbiddenSubstrings {
			if strings.Contains(dep, forbidden) {
				violations = append(violations, dep+" (forbidden: "+forbidden+")")
			}
		}
	}
	assert.Empty(t, violations, "pkg/gateway/client transitive dependencies must remain thin:\n%s", strings.Join(violations, "\n"))
}

func TestProductionFilesDoNotImportTestingPackages(t *testing.T) {
	t.Parallel()

	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok, "runtime.Caller failed")
	pkgDir := filepath.Dir(thisFile)

	entries, err := filepath.Glob(filepath.Join(pkgDir, "*.go"))
	require.NoError(t, err)
	require.NotEmpty(t, entries)

	fset := token.NewFileSet()
	var violations []string
	for _, filePath := range entries {
		base := filepath.Base(filePath)
		if strings.HasSuffix(base, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filePath, nil, parser.ImportsOnly)
		require.NoError(t, err, "parse %s", base)
		for _, imp := range file.Imports {
			pathVal, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if pathVal == "testing" || pathVal == "net/http/httptest" || strings.HasPrefix(pathVal, "testing/") {
				violations = append(violations, base+" imports "+pathVal)
			}
		}
	}
	assert.Empty(t, violations, "production pkg/gateway files must not import testing/httptest:\n%s", strings.Join(violations, "\n"))
}
