package guardrails_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const (
	defaultMaxCyclomaticComplexity     = 35
	phase3ServiceMaxComplexity         = 18
	refactoredHotspotMaxComplexity     = 25
	complexityGuardrailGeneratedSuffix = ".gen.go"
)

var phase3StrictComplexityPackages = []string{
	"internal/files/",
	"internal/batches/",
	"internal/admission/",
	"internal/scim/",
	"internal/bootstrap/",
	"internal/audit/",
	"internal/controlplane/",
}

// refactoredComplexityHotspots lists the 10 functions decomposed in PR-32 (T3.13/T3.14).
// None of these may regress above refactoredHotspotMaxComplexity (25).
var refactoredComplexityHotspots = []string{
	"pkg/gateway/sdk.go:New",
	"internal/router/filters.go:(*FilterPipeline).FilterEligibleDeploymentsForGroup",
	"internal/ratelimit/descriptors.go:(*Limiter).acquireDescriptorsLocal",
	"cmd/catalog-sync/main.go:main",
	"internal/server/handlers_responses.go:(*GatewayServer).handleResponsesStream",
	"internal/validation/validator.go:(*Validator).ValidateChatRequest",
	"internal/router/nonchat_execution.go:executeNonChat",
	"internal/ratelimit/limiter.go:(*Limiter).acquireLocal",
	"internal/auth/rbac.go:evaluateModelAccessGroupsFromData",
	"internal/auth/service.go:(*Service).AuthenticateVirtualKey",
}

// legacyComplexityBaseline pins the exact upper bound for pre-existing production
// functions that still exceed defaultMaxCyclomaticComplexity (35). New functions may
// never exceed 35, existing functions may never grow more complex, and stale entries
// that drop to <= 35 must be removed so this ratchet only shrinks.
var legacyComplexityBaseline = map[string]int{
	"cmd/gateway/main.go:run":                                                                 42,
	"internal/a2a/grpc_server.go:(*GRPCServer).SubscribeToTask":                               42,
	"internal/a2a/streaming.go:(*RouterService).SendStreamingMessage":                         47,
	"internal/a2a/streaming.go:(*RouterService).invokeUpstreamAgentStream":                    38,
	"internal/a2a/streams.go:(*StreamSubscriber).SubscribeTaskStreamForAgent":                 51,
	"internal/adapter/anthropic/adapter.go:toAnthropicRequestWithMap":                         45,
	"internal/adapter/gemini/adapter.go:(*Adapter).Embeddings":                                38,
	"internal/adapter/gemini/adapter.go:(*Adapter).StreamChatCompletion":                      53,
	"internal/adapter/gemini/adapter.go:(*Adapter).buildGeminiGenerateContentRequest":         39,
	"internal/auth/impersonation.go:(*Service).ResolveImpersonatedOperator":                   48,
	"internal/auth/rbac.go:(*RBACEngine).AuthorizeRequestedModelWithEval":                     50,
	"internal/auth/resolver.go:(*AuthResolver).resolveOrProvisionUser":                        45,
	"internal/auth/rotation.go:(*KeyRotationManager).RunOnce":                                 43,
	"internal/auth/service.go:(*Service).AuthenticateOperatorWithSource":                      44,
	"internal/auth/service.go:(*Service).AuthenticateSelfServiceUser":                         39,
	"internal/auth/service.go:(*Service).UpdateVirtualKey":                                    36,
	"internal/auth/service.go:(*Service).resolveVirtualKeyIdentity":                           36,
	"internal/mcp/adapter_2024_sse.go:(*HTTPSSEServer2024Transport).getOrCreateSession":       38,
	"internal/mcp/auth_resolver.go:(*AuthResolver).ResolveStrategy":                           47,
	"internal/mcp/auth_resolver.go:(*MCPJWTSigner).SignAndVerifyClaims":                       64,
	"internal/mcp/hub.go:(*Hub).acquireMCPToolQuota":                                          44,
	"internal/mcp/hub.go:(*Hub).dispatchScopedRequest":                                        41,
	"internal/modelcatalog/catalog.go:inferQualityTier":                                       49,
	"internal/modelmgmt/repository.go:EnrichDiscoveredModel":                                  40,
	"internal/modelmgmt/service.go:(*Service).ListVisibleModelsForIdentity":                   52,
	"internal/orchestrator/tool_loop.go:(*ToolLoopOrchestrator).ExecuteLoop":                  44,
	"internal/ratelimit/descriptors.go:(*Limiter).AcquireDescriptorsWithSettlementIDAndMeta":  41,
	"internal/ratelimit/limiter.go:(*Limiter).acquireInternalWithSettlementID":                44,
	"internal/router/chat_execution.go:(*ReliabilityManager).executeStreamGroupHop":           43,
	"internal/router/chat_execution.go:(*ReliabilityManager).executeStreamTierSequential":     38,
	"internal/router/intelligent_router.go:(*IntelligentRouter).resolveDynamicProviderModel":  57,
	"internal/router/reliability.go:(*ReliabilityManager).getEligibleDeploymentsDetailed":     42,
	"internal/server/handlers_inference.go:(*GatewayServer).handleEmbeddings":                 36,
	"internal/server/handlers_inference.go:applyRoutingHintHeadersToExtensions":               52,
	"internal/server/handlers_legacy_completions.go:(*GatewayServer).handleLegacyCompletions": 38,
	"internal/server/handlers_messages.go:(*GatewayServer).handleAnthropicMessages":           46,
	"internal/server/handlers_messages.go:(*GatewayServer).streamAnthropicMessages":           52,
	"internal/server/handlers_realtime.go:(*GatewayServer).handleRealtimeWebSocket":           36,
	"internal/storage/memory_spend_audit.go:(*MemoryRepository).RecordSpendBatch":             44,
	"pkg/gateway/routing.go:populateChatResultFromHeaders":                                    41,
}

func TestCyclomaticComplexityBudgets(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	scores := collectProductionCyclomaticComplexities(t, root)

	for _, key := range refactoredComplexityHotspots {
		got, ok := scores[key]
		if !ok {
			t.Errorf("refactored hotspot %q not found in AST scan", key)
			continue
		}
		if got > refactoredHotspotMaxComplexity {
			t.Errorf("refactored hotspot %s has cyclomatic complexity %d > %d", key, got, refactoredHotspotMaxComplexity)
		}
	}

	seenBaseline := make(map[string]bool, len(legacyComplexityBaseline))
	for key, got := range scores {
		if isPhase3StrictPackage(key) && got > phase3ServiceMaxComplexity {
			t.Errorf("Phase 3 service function %s has cyclomatic complexity %d > %d", key, got, phase3ServiceMaxComplexity)
			continue
		}
		if limit, baselined := legacyComplexityBaseline[key]; baselined {
			seenBaseline[key] = true
			if got > limit {
				t.Errorf("legacy function %s regressed in complexity: %d > baseline %d", key, got, limit)
			}
			if got <= defaultMaxCyclomaticComplexity {
				t.Errorf("legacy baseline entry %s is now <= %d (%d); remove it from legacyComplexityBaseline", key, defaultMaxCyclomaticComplexity, got)
			}
			continue
		}
		if got > defaultMaxCyclomaticComplexity {
			t.Errorf("function %s has cyclomatic complexity %d > default ceiling %d (decompose into smaller helpers)", key, got, defaultMaxCyclomaticComplexity)
		}
	}

	for key := range legacyComplexityBaseline {
		if !seenBaseline[key] {
			t.Errorf("stale legacyComplexityBaseline entry %q no longer exists; remove it", key)
		}
	}
}

func isPhase3StrictPackage(funcKey string) bool {
	for _, prefix := range phase3StrictComplexityPackages {
		if strings.HasPrefix(funcKey, prefix) {
			return true
		}
	}
	return false
}

func collectProductionCyclomaticComplexities(t *testing.T, root string) map[string]int {
	t.Helper()
	scores := make(map[string]int)
	fset := token.NewFileSet()

	for _, topDir := range []string{"internal", "pkg", "cmd"} {
		startDir := filepath.Join(root, topDir)
		err := filepath.WalkDir(startDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if shouldSkipComplexityDir(root, path) {
					return filepath.SkipDir
				}
				return nil
			}
			if !isProductionGoSource(path) {
				return nil
			}
			return scanFileComplexities(fset, root, path, scores)
		})
		if err != nil {
			t.Fatalf("walk %s: %v", topDir, err)
		}
	}
	return scores
}

func shouldSkipComplexityDir(root, absPath string) bool {
	rel, err := filepath.Rel(root, absPath)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	return rel == "internal/openapi" ||
		strings.HasPrefix(rel, "internal/openapi/") ||
		rel == "internal/a2a/pb" ||
		strings.HasPrefix(rel, "internal/a2a/pb/") ||
		rel == "internal/mcp/spec" ||
		strings.HasPrefix(rel, "internal/mcp/spec/")
}

func isProductionGoSource(path string) bool {
	if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
		return false
	}
	if strings.HasSuffix(path, complexityGuardrailGeneratedSuffix) || strings.HasSuffix(path, ".pb.go") {
		return false
	}
	return true
}

func scanFileComplexities(fset *token.FileSet, root, absPath string, scores map[string]int) error {
	file, err := parser.ParseFile(fset, absPath, nil, 0)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, absPath)
	if err != nil {
		return err
	}
	rel = filepath.ToSlash(rel)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		key := rel + ":" + formatFuncSymbol(fn)
		scores[key] = computeFuncCyclomaticComplexity(fn)
	}
	return nil
}

func formatFuncSymbol(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := formatRecvType(fn.Recv.List[0].Type)
	return "(" + recv + ")." + fn.Name.Name
}

func formatRecvType(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return "*" + formatRecvType(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return formatRecvType(t.X)
	case *ast.IndexListExpr:
		return formatRecvType(t.X)
	default:
		return ""
	}
}

func computeFuncCyclomaticComplexity(fn *ast.FuncDecl) int {
	complexity := 1
	ast.Inspect(fn, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			complexity++
		case *ast.CaseClause:
			if node.List != nil {
				complexity++
			}
		case *ast.CommClause:
			if node.Comm != nil {
				complexity++
			}
		case *ast.BinaryExpr:
			if node.Op == token.LAND || node.Op == token.LOR {
				complexity++
			}
		}
		return true
	})
	return complexity
}
