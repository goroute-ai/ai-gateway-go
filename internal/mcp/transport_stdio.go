package mcp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/auth/upstream"
	"github.com/goroute-ai/ai-gateway-go/internal/bufpool"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
)

// Sentinel errors returned by StdioTransport when subprocess validation or execution fails.
var (
	ErrBinaryNotAllowed   = errors.New("mcp: stdio binary is not in approved allowlist")
	ErrStdioProcessFailed = errors.New("mcp: stdio subprocess failed")
)

// StdioSecurityPolicy defines the sandboxing and allowlist rules for subprocess execution.
type StdioSecurityPolicy struct {
	AllowedBinaries []string      `json:"allowed_binaries"`
	DefaultTimeout  time.Duration `json:"default_timeout"`
	MaxOutputBytes  int64         `json:"max_output_bytes"`
}

// StdioTransport executes local tools via isolated stdio subprocesses.
type StdioTransport struct {
	policy StdioSecurityPolicy
	vault  *auth.Vault
}

// SetVault attaches the Vault instance used to decrypt encrypted MCP static headers
// before projecting allowlisted safe environment variables to the subprocess.
func (t *StdioTransport) SetVault(v *auth.Vault) {
	if t == nil {
		return
	}
	t.vault = v
}

// NewStdioTransport creates a new StdioTransport with the given security policy.
func NewStdioTransport(policy StdioSecurityPolicy) *StdioTransport {
	if policy.DefaultTimeout <= 0 {
		policy.DefaultTimeout = 30 * time.Second
	}
	if policy.MaxOutputBytes <= 0 {
		policy.MaxOutputBytes = 10 * 1024 * 1024 // 10MB
	}
	return &StdioTransport{
		policy: policy,
	}
}

// parseCommandLine splits a command string into arguments respecting single, double quotes, and backslash escapes.
func parseCommandLine(cmdStr string) []string {
	var args []string
	var current strings.Builder
	inQuote := false
	var quoteChar rune
	isEscaped := false

	for _, r := range cmdStr {
		if isEscaped {
			current.WriteRune(r)
			isEscaped = false
			continue
		}
		if r == '\\' {
			isEscaped = true
			continue
		}
		switch {
		case !inQuote && (r == '\'' || r == '"'):
			inQuote = true
			quoteChar = r
		case inQuote && r == quoteChar:
			inQuote = false
			quoteChar = 0
		case !inQuote && (r == ' ' || r == '\t'):
			if current.Len() > 0 {
				args = append(args, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		args = append(args, current.String())
	}
	return args
}

// resolveAllowedBinary verifies that the canonical resolved binary path is in the approved
// allowlist and returns that canonical path so callers execute the exact verified file.
// Bare basenames, relative paths, and wildcards ("*") are rejected to prevent PATH/directory spoofing.
func (t *StdioTransport) resolveAllowedBinary(binaryPath string) (string, bool) {
	if len(t.policy.AllowedBinaries) == 0 {
		return "", false
	}
	cleanTarget, err := canonicalExecutablePath(binaryPath)
	if err != nil {
		return "", false
	}
	for _, allowed := range t.policy.AllowedBinaries {
		trimmed := strings.TrimSpace(allowed)
		if trimmed == "" || trimmed == "*" || !filepath.IsAbs(trimmed) {
			continue
		}
		cleanAllowed, err := canonicalExecutablePath(trimmed)
		if err != nil {
			continue
		}
		if cleanAllowed == cleanTarget {
			return cleanTarget, true
		}
	}
	return "", false
}

// isBinaryAllowed checks if the canonical resolved binary path is in the approved allowlist.
// Bare basenames, relative paths, and wildcards ("*") are rejected to prevent PATH/directory spoofing.
func (t *StdioTransport) isBinaryAllowed(binaryPath string) bool {
	_, ok := t.resolveAllowedBinary(binaryPath)
	return ok
}

func canonicalExecutablePath(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !filepath.IsAbs(trimmed) {
		return "", errors.New("binary path must be absolute")
	}
	cleaned := filepath.Clean(trimmed)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved), nil
	}
	return cleaned, nil
}

// RoundTrip dispatches a single JSON-RPC request to the stdio subprocess and reads the response.
func (t *StdioTransport) RoundTrip(
	ctx context.Context,
	server *domain.MCPServer,
	_ upstream.Strategy,
	_ *upstream.AuthContext,
	reqBytes []byte,
	_ http.Header,
) (*JSONRPCResponse, http.Header, error) {
	if server == nil {
		return nil, nil, errors.New("mcp stdio: nil server")
	}

	rawCmd := strings.TrimPrefix(server.EndpointURL, "stdio://")
	args := parseCommandLine(rawCmd)
	if len(args) == 0 {
		return nil, nil, errors.New("mcp stdio: empty command")
	}

	binaryPath := args[0]
	resolvedBinary, ok := t.resolveAllowedBinary(binaryPath)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrBinaryNotAllowed, binaryPath)
	}

	execCtx, cancel := context.WithTimeout(ctx, t.policy.DefaultTimeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, resolvedBinary, args[1:]...)

	// Scrub environment variables: strictly isolate process from gateway master keys and secrets
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"LANG=en_US.UTF-8",
		"GOROUTE_SANDBOX=1",
	}

	// Decrypt and apply only allowlisted safe environment variables from static headers.
	decryptedStatic, err := DecryptStaticHeaders(t.vault, server.OrgID, server.ID, server.StaticHeaders)
	if err != nil {
		return nil, nil, fmt.Errorf("mcp stdio: decrypt static headers: %w", err)
	}
	for k, v := range decryptedStatic {
		safeKey := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(k), "-", "_"))
		if isAllowedStdioEnvKey(safeKey) && !strings.ContainsRune(v, 0) {
			cmd.Env = append(cmd.Env, safeKey+"="+v)
		}
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("mcp stdio: open stdin: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("mcp stdio: open stdout: %w", err)
	}

	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("mcp stdio: start process: %w", err)
	}

	// Write newline-delimited JSON-RPC request
	go func() {
		defer func() { _ = stdin.Close() }()
		_, _ = stdin.Write(reqBytes)
		_, _ = stdin.Write([]byte("\n"))
	}()

	// Read response from stdout
	maxOut := int(t.policy.MaxOutputBytes)
	if maxOut < 2*1024*1024 {
		maxOut = 2 * 1024 * 1024
	}
	scanner := bufio.NewScanner(io.LimitReader(stdout, t.policy.MaxOutputBytes))
	bufPtr := bufpool.GetScannerBuf()
	defer bufpool.PutScannerBuf(bufPtr)
	scanner.Buffer((*bufPtr)[:0], maxOut)
	var responseLine string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			responseLine = line
			break
		}
	}

	// Drain stderr in background for error reporting if process fails
	var errOutput strings.Builder
	var stderrWG sync.WaitGroup
	if stderr != nil {
		stderrWG.Add(1)
		go func() {
			defer stderrWG.Done()
			errScanner := bufio.NewScanner(io.LimitReader(stderr, 4096))
			for errScanner.Scan() {
				errOutput.WriteString(errScanner.Text() + "\n")
			}
		}()
	}

	_ = cmd.Wait()
	stderrWG.Wait()

	if responseLine == "" {
		errMsg := errOutput.String()
		if errMsg != "" {
			return nil, nil, fmt.Errorf("%w: process exited without response (stderr: %s)", ErrStdioProcessFailed, strings.TrimSpace(errMsg))
		}
		return nil, nil, fmt.Errorf("%w: process exited without producing JSON-RPC output", ErrStdioProcessFailed)
	}

	var jsonRPCResp JSONRPCResponse
	if err := decodeJSONWithNumbers([]byte(responseLine), &jsonRPCResp); err != nil {
		return nil, nil, fmt.Errorf("mcp stdio: decode json-rpc response: %w (raw: %s)", err, responseLine)
	}

	return &jsonRPCResp, http.Header{}, nil
}

func isAllowedStdioEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	if strings.HasPrefix(key, "MCP_") {
		return true
	}
	switch key {
	case "TZ", "NO_COLOR", "DEBUG", "LC_ALL":
		return true
	default:
		return false
	}
}
