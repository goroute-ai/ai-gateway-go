package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// DefaultMaxResponseBytes is the default bound applied to ordinary JSON, error,
// and control-plane response bodies read by the SDK (32 MiB).
const DefaultMaxResponseBytes int64 = 32 << 20

// ErrResponseTooLarge indicates that an ordinary (non-streaming) SDK response
// exceeded the configured bound. Callers should use a streaming file helper for
// large content.
var ErrResponseTooLarge = errors.New("gateway response exceeds maximum allowed size")

var defaultHTTPClient = newDefaultHTTPClient()

func newDefaultHTTPClient() *http.Client {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.DialContext = (&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 60 * time.Second
	transport.ExpectContinueTimeout = 1 * time.Second
	transport.IdleConnTimeout = 90 * time.Second
	return &http.Client{
		Transport: transport,
		Timeout:   0,
	}
}

// Client is a thin, remote-only Go client for GoRoute AI Gateway HTTP, SSE, and WebSocket APIs.
// Client is safe for concurrent use by multiple goroutines and owns no background goroutines,
// so no Close method is required on Client itself. Callers must still close streaming readers
// returned by OpenFileContent and RealtimeSession instances returned by ConnectRealtime or
// ConnectRealtimeWithHints.
type Client struct {
	baseURL          string
	apiKey           string
	masterKey        string
	httpClient       *http.Client
	borrowed         bool
	maxResponseBytes int64
}

// New constructs a thin remote Client targeting baseURL with apiKey.
func New(baseURL, apiKey string, opts ...Option) *Client {
	cleanKey := strings.TrimSpace(apiKey)
	c := &Client{
		baseURL:          strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:           cleanKey,
		masterKey:        cleanKey,
		httpClient:       defaultHTTPClient,
		maxResponseBytes: DefaultMaxResponseBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.httpClient == nil {
		c.httpClient = defaultHTTPClient
	}
	if c.maxResponseBytes <= 0 {
		c.maxResponseBytes = DefaultMaxResponseBytes
	}
	return c
}

// WithKey returns a shallow copy authenticated solely with virtualKey, clearing any inherited admin key.
func (c *Client) WithKey(virtualKey string) *Client {
	return &Client{
		baseURL:          c.baseURL,
		apiKey:           strings.TrimSpace(virtualKey),
		masterKey:        "",
		httpClient:       c.httpClient,
		borrowed:         true,
		maxResponseBytes: c.maxResponseBytes,
	}
}

// WithAdminKey returns a shallow copy authenticated with adminKey for both data-plane and control-plane calls.
func (c *Client) WithAdminKey(adminKey string) *Client {
	cleanKey := strings.TrimSpace(adminKey)
	return &Client{
		baseURL:          c.baseURL,
		apiKey:           cleanKey,
		masterKey:        cleanKey,
		httpClient:       c.httpClient,
		borrowed:         true,
		maxResponseBytes: c.maxResponseBytes,
	}
}

// BaseURL returns the normalized gateway base URL.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

// APIKey returns the data-plane bearer key configured on this client.
func (c *Client) APIKey() string {
	if c == nil {
		return ""
	}
	return c.apiKey
}

// AdminKey returns the administrative key configured on this client, or empty for scoped WithKey clients.
func (c *Client) AdminKey() string {
	if c == nil {
		return ""
	}
	return c.masterKey
}

// HTTPClient returns the underlying *http.Client used by this remote client.
func (c *Client) HTTPClient() *http.Client {
	if c == nil || c.httpClient == nil {
		return defaultHTTPClient
	}
	return c.httpClient
}

// MaxResponseBytes returns the configured non-streaming response buffer cap.
func (c *Client) MaxResponseBytes() int64 {
	if c == nil || c.maxResponseBytes <= 0 {
		return DefaultMaxResponseBytes
	}
	return c.maxResponseBytes
}

func (c *Client) adminToken() string {
	if c.masterKey != "" {
		return c.masterKey
	}
	return c.apiKey
}

// ReadBoundedBody reads at most limit bytes from body, returning ErrResponseTooLarge when exceeded.
func ReadBoundedBody(body io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = DefaultMaxResponseBytes
	}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: response exceeds %d bytes; use a streaming file API for large content", ErrResponseTooLarge, limit)
	}
	return data, nil
}

// ReadErrorBody bounds error diagnostics to 1 MiB.
func ReadErrorBody(body io.Reader) []byte {
	data, _ := io.ReadAll(io.LimitReader(body, 1<<20))
	return data
}

func (c *Client) readBoundedResponse(body io.Reader) ([]byte, error) {
	return ReadBoundedBody(body, c.MaxResponseBytes())
}

// DoRequest executes an HTTP request against baseURL+path with bounded response reading.
func (c *Client) DoRequest(ctx context.Context, method, path, authToken, contentType string, body io.Reader) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+authToken)
	}
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("gateway error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}

// DoRawPost issues a POST request authenticated with the client's API key.
func (c *Client) DoRawPost(ctx context.Context, path, contentType string, body io.Reader) ([]byte, error) {
	return c.DoRequest(ctx, http.MethodPost, path, c.apiKey, contentType, body)
}

// DoJSON marshals reqBody (when non-nil), invokes DoRequest, and unmarshals the JSON response into Resp.
func DoJSON[Resp any](ctx context.Context, c *Client, method, path, authToken string, reqBody any) (*Resp, error) {
	var bodyReader io.Reader
	var contentType string
	if reqBody != nil {
		bodyBytes, err := json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("marshal request for %s: %w", path, err)
		}
		bodyReader = bytes.NewReader(bodyBytes)
		contentType = "application/json"
	}
	raw, err := c.DoRequest(ctx, method, path, authToken, contentType, bodyReader)
	if err != nil {
		return nil, err
	}
	var out Resp
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode response from %s: %w", path, err)
	}
	return &out, nil
}

type chatWireRequest struct {
	Model             string            `json:"model"`
	Messages          []Message         `json:"messages"`
	Tools             []Tool            `json:"tools,omitempty"`
	ToolChoice        any               `json:"tool_choice,omitempty"`
	Temperature       *float64          `json:"temperature,omitempty"`
	TopP              *float64          `json:"top_p,omitempty"`
	MaxTokens         *int              `json:"max_tokens,omitempty"`
	Stop              []string          `json:"stop,omitempty"`
	Stream            bool              `json:"stream,omitempty"`
	ResponseFormat    *ResponseFormat   `json:"response_format,omitempty"`
	ReasoningEffort   string            `json:"reasoning_effort,omitempty"`
	User              string            `json:"user,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	ExtraParams       map[string]any    `json:"extra_params,omitempty"`
	GoRouteExtensions *RoutingHints     `json:"goroute_extensions,omitempty"`
}

func buildChatWireRequest(req ChatRequest, stream bool) chatWireRequest {
	wire := chatWireRequest{
		Model:           req.Model,
		Messages:        slices.Clone(req.Messages),
		Tools:           slices.Clone(req.Tools),
		ToolChoice:      req.ToolChoice,
		Temperature:     req.Temperature,
		TopP:            req.TopP,
		MaxTokens:       req.MaxTokens,
		Stop:            slices.Clone(req.Stop),
		Stream:          stream,
		ResponseFormat:  req.ResponseFormat,
		ReasoningEffort: req.ReasoningEffort,
		User:            req.User,
		Metadata:        maps.Clone(req.Metadata),
		ExtraParams:     maps.Clone(req.ExtraParams),
	}
	if req.RoutingHints != nil {
		h := *req.RoutingHints
		h.AllowedRegion = strings.TrimSpace(h.AllowedRegion)
		h.SessionID = strings.TrimSpace(h.SessionID)
		h.PreferredDeploymentID = strings.TrimSpace(h.PreferredDeploymentID)
		h.RoutingStrategy = strings.TrimSpace(h.RoutingStrategy)
		h.Tags = slices.Clone(h.Tags)
		if h.DropUnsupportedParams != nil {
			drop := *h.DropUnsupportedParams
			h.DropUnsupportedParams = &drop
		}
		wire.GoRouteExtensions = &h
	}
	return wire
}

// Chat executes a 1-line chat completion request via `POST /v1/chat/completions`.
func (c *Client) Chat(ctx context.Context, model, userPrompt string, opts ...RequestOption) (*ChatResult, error) {
	req := ChatRequest{
		Model: model,
		Messages: []Message{
			{Role: "user", Content: userPrompt},
		},
	}
	return c.ChatWithMessages(ctx, req, opts...)
}

// ChatWithMessages sends a multi-turn, tool-enabled, or customized chat completion request.
func (c *Client) ChatWithMessages(ctx context.Context, req ChatRequest, opts ...RequestOption) (*ChatResult, error) {
	req.ExtraParams = maps.Clone(req.ExtraParams)
	req.Metadata = maps.Clone(req.Metadata)
	req.Messages = slices.Clone(req.Messages)
	for _, opt := range opts {
		if opt != nil {
			opt(&req)
		}
	}

	bodyBytes, err := json.Marshal(buildChatWireRequest(req, false))
	if err != nil {
		return nil, fmt.Errorf("marshal chat request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gateway error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var pubRaw ChatResponse
	if err := json.Unmarshal(respBody, &pubRaw); err != nil {
		return nil, fmt.Errorf("decode chat response: %w", err)
	}
	res := &ChatResult{
		Provider: pubRaw.Provider,
		Model:    pubRaw.Model,
		Usage:    pubRaw.Usage,
		Raw:      pubRaw,
	}
	if len(pubRaw.Choices) > 0 {
		res.Content = pubRaw.Choices[0].Message.Content
		res.ReasoningContent = pubRaw.Choices[0].Message.ReasoningContent
		res.ToolCalls = pubRaw.Choices[0].Message.ToolCalls
		res.FinishReason = pubRaw.Choices[0].FinishReason
	}
	PopulateChatResultFromHeaders(res, resp.Header)
	return res, nil
}

// ListModels returns the IDs of all models visible to the caller via `GET /v1/models`.
func (c *Client) ListModels(ctx context.Context) ([]string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list models error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &list); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list.Data))
	for _, m := range list.Data {
		ids = append(ids, m.ID)
	}
	return ids, nil
}

// CallMCP sends a raw JSON-RPC 2.0 payload to an MCP endpoint.
func (c *Client) CallMCP(ctx context.Context, route string, reqBody []byte, headers http.Header) (*MCPResponse, error) {
	route = strings.TrimPrefix(route, "/mcp")
	route = strings.TrimPrefix(route, "/")
	targetURL := c.baseURL + "/mcp"
	if route != "" {
		targetURL += "/" + route
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}

	token := c.apiKey
	if token == "" && !c.borrowed {
		token = c.masterKey
	}
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	for k, vals := range headers {
		httpReq.Header.Del(k)
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}

	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := c.readBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("mcp request error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var rpcResp MCPResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode json-rpc response (HTTP %d): %w (body: %s)", resp.StatusCode, err, string(respBody))
	}
	return &rpcResp, nil
}

// ListMCPTools retrieves available tools from the Virtual Hub, scoped server, or curated toolset.
func (c *Client) ListMCPTools(ctx context.Context, route string) ([]map[string]any, error) {
	reqBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	resp, err := c.CallMCP(ctx, route, reqBody, nil)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("mcp error (%d): %s", resp.Error.Code, resp.Error.Message)
	}
	resultMap, ok := resp.Result.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unexpected result format: %T", resp.Result)
	}
	rawTools, ok := resultMap["tools"].([]any)
	if !ok {
		return []map[string]any{}, nil
	}
	tools := make([]map[string]any, 0, len(rawTools))
	for _, t := range rawTools {
		if tm, ok := t.(map[string]any); ok {
			tools = append(tools, tm)
		}
	}
	return tools, nil
}

// CallMCPTool executes a tool on the target MCP endpoint.
func (c *Client) CallMCPTool(ctx context.Context, route, name string, args map[string]any) (*MCPResponse, error) {
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	}
	reqBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return c.CallMCP(ctx, route, reqBytes, nil)
}

// CreateEmbedding generates vector embeddings via `POST /v1/embeddings`.
func (c *Client) CreateEmbedding(ctx context.Context, req EmbeddingRequest) (*EmbeddingResponse, error) {
	return DoJSON[EmbeddingResponse](ctx, c, http.MethodPost, "/v1/embeddings", c.apiKey, req)
}

// CreateModeration classifies content safety via `POST /v1/moderations`.
func (c *Client) CreateModeration(ctx context.Context, req ModerationRequest) (*ModerationResponse, error) {
	return DoJSON[ModerationResponse](ctx, c, http.MethodPost, "/v1/moderations", c.apiKey, req)
}

// CreateResponse executes a non-streaming OpenAI Responses API call via `POST /v1/responses`.
func (c *Client) CreateResponse(ctx context.Context, req ResponseRequest) (*ResponseOutput, error) {
	req.Stream = false
	return DoJSON[ResponseOutput](ctx, c, http.MethodPost, "/v1/responses", c.apiKey, req)
}

// CreateImage generates images via `POST /v1/images/generations`.
func (c *Client) CreateImage(ctx context.Context, req ImageGenerationRequest) (*ImageResponse, error) {
	return DoJSON[ImageResponse](ctx, c, http.MethodPost, "/v1/images/generations", c.apiKey, req)
}

// CreateSpeech synthesizes spoken audio bytes via `POST /v1/audio/speech`.
func (c *Client) CreateSpeech(ctx context.Context, req SpeechRequest) ([]byte, error) {
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal speech request: %w", err)
	}
	return c.DoRawPost(ctx, "/v1/audio/speech", "application/json", bytes.NewReader(bodyBytes))
}

// Tokenize counts tokens via `POST /v1/tokenize`.
func (c *Client) Tokenize(ctx context.Context, req TokenizeRequest) (*TokenizeResponse, error) {
	return DoJSON[TokenizeResponse](ctx, c, http.MethodPost, "/v1/tokenize", c.apiKey, req)
}

// CountTokens counts Anthropic-format tokens via `POST /v1/messages/count_tokens`.
func (c *Client) CountTokens(ctx context.Context, req CountTokensRequest) (*CountTokensResponse, error) {
	return DoJSON[CountTokensResponse](ctx, c, http.MethodPost, "/v1/messages/count_tokens", c.apiKey, req)
}

// GetSpendSummary retrieves the FinOps ledger summary via `GET /admin/v1/spend/summary`.
func (c *Client) GetSpendSummary(ctx context.Context) (*SpendSummaryResponse, error) {
	return DoJSON[SpendSummaryResponse](ctx, c, http.MethodGet, "/admin/v1/spend/summary", c.adminToken(), nil)
}

// GetConfig retrieves the sanitized runtime configuration via `GET /admin/v1/config`.
func (c *Client) GetConfig(ctx context.Context) (map[string]any, error) {
	res, err := DoJSON[map[string]any](ctx, c, http.MethodGet, "/admin/v1/config", c.adminToken(), nil)
	if err != nil {
		return nil, err
	}
	return *res, nil
}

type multipartFilePart struct {
	field  string
	name   string
	reader io.Reader
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *contextReader) Read(p []byte) (int, error) {
	if cr.ctx != nil {
		if err := cr.ctx.Err(); err != nil {
			return 0, err
		}
	}
	return cr.r.Read(p)
}

func streamMultipart(ctx context.Context, fields [][2]string, files []multipartFilePart) (io.ReadCloser, string) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()
	go func() {
		if err := writeMultipartBody(ctx, mw, fields, files); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()
	return pr, contentType
}

func writeMultipartBody(ctx context.Context, mw *multipart.Writer, fields [][2]string, files []multipartFilePart) error {
	for _, field := range fields {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := mw.WriteField(field[0], field[1]); err != nil {
			return err
		}
	}
	for _, file := range files {
		if file.reader == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		part, err := mw.CreateFormFile(file.field, file.name)
		if err != nil {
			return err
		}
		if _, err := io.Copy(part, &contextReader{ctx: ctx, r: file.reader}); err != nil {
			return err
		}
	}
	return nil
}

// TranscribeAudio transcribes or translates audio via `POST /v1/audio/transcriptions` or `/v1/audio/translations`.
func (c *Client) TranscribeAudio(ctx context.Context, req AudioTranscriptionRequest) (*AudioTranscriptionResult, error) {
	if req.Audio == nil {
		return nil, errors.New("audio reader is required")
	}
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" {
		fileName = "audio.wav"
	}
	fields := [][2]string{{"model", req.Model}}
	if req.Language != "" {
		fields = append(fields, [2]string{"language", req.Language})
	}
	if req.Prompt != "" {
		fields = append(fields, [2]string{"prompt", req.Prompt})
	}
	if req.ResponseFormat != "" {
		fields = append(fields, [2]string{"response_format", req.ResponseFormat})
	}
	body, contentType := streamMultipart(ctx, fields, []multipartFilePart{{field: "file", name: fileName, reader: req.Audio}})
	defer func() { _ = body.Close() }()

	path := "/v1/audio/transcriptions"
	if req.IsTranslation {
		path = "/v1/audio/translations"
	}
	raw, err := c.DoRawPost(ctx, path, contentType, body)
	if err != nil {
		return nil, err
	}
	var out AudioTranscriptionResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode audio response from %s: %w", path, err)
	}
	return &out, nil
}

// UploadFileStream uploads a file via `POST /v1/files` from r using a streaming multipart encoder.
func (c *Client) UploadFileStream(ctx context.Context, filename, purpose string, r io.Reader) (*FileObject, error) {
	if r == nil {
		return nil, errors.New("file content reader is required")
	}
	fileName := strings.TrimSpace(filename)
	if fileName == "" {
		fileName = "upload.jsonl"
	}
	purpose = strings.TrimSpace(purpose)
	if purpose == "" {
		purpose = "batch"
	}
	body, contentType := streamMultipart(ctx, [][2]string{{"purpose", purpose}}, []multipartFilePart{{field: "file", name: fileName, reader: r}})
	defer func() { _ = body.Close() }()

	raw, err := c.DoRequest(ctx, http.MethodPost, "/v1/files", c.apiKey, contentType, body)
	if err != nil {
		return nil, err
	}
	var out FileObject
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode upload file response: %w", err)
	}
	return &out, nil
}

// OpenFileContent returns a streaming reader for a stored file via `GET /v1/files/{id}/content`.
// The caller must close the returned io.ReadCloser to release the underlying HTTP connection.
func (c *Client) OpenFileContent(ctx context.Context, fileID string) (io.ReadCloser, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/files/"+url.PathEscape(fileID)+"/content", nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		errBody := ReadErrorBody(resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("gateway error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	return resp.Body, nil
}
