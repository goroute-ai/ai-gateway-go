package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	clientScannerInitCap   = 64 * 1024
	clientScannerMaxPooled = 256 * 1024
)

var clientScannerBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, clientScannerInitCap)
		return &b
	},
}

func getClientScannerBuf() *[]byte {
	return clientScannerBufPool.Get().(*[]byte)
}

func putClientScannerBuf(p *[]byte) {
	if p == nil || cap(*p) > clientScannerMaxPooled {
		return
	}
	*p = (*p)[:cap(*p)]
	clientScannerBufPool.Put(p)
}

type streamToolCallDelta struct {
	Index        *int           `json:"index,omitempty"`
	ID           string         `json:"id,omitempty"`
	Type         string         `json:"type,omitempty"`
	Function     FunctionCall   `json:"function"`
	ExtraContent map[string]any `json:"extra_content,omitempty"`
}

type streamChunkFrame struct {
	ID      string `json:"id,omitempty"`
	Object  string `json:"object,omitempty"`
	Created int64  `json:"created,omitempty"`
	Model   string `json:"model"`
	Choices []struct {
		Index int `json:"index"`
		Delta struct {
			Role             string                `json:"role,omitempty"`
			Content          string                `json:"content,omitempty"`
			ReasoningContent string                `json:"reasoning_content,omitempty"`
			ToolCalls        []streamToolCallDelta `json:"tool_calls,omitempty"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason,omitempty"`
	} `json:"choices"`
	Usage *UsageInfo      `json:"usage,omitempty"`
	Error json.RawMessage `json:"error"`
}

// StreamChat executes a streaming SSE chat completion (`stream: true`), invoking onDelta
// for each text token as it arrives and returning the aggregated ChatResult.
func (c *Client) StreamChat(ctx context.Context, model, userPrompt string, onDelta func(delta string) error, opts ...RequestOption) (*ChatResult, error) {
	return c.StreamChatWithMessages(ctx, ChatRequest{
		Model: model,
		Messages: []Message{
			{Role: "user", Content: userPrompt},
		},
	}, onDelta, opts...)
}

// StreamChatWithMessages executes a multi-turn, tool-enabled streaming SSE chat completion
// (`stream: true`), invoking onDelta for each text token as it arrives and returning the
// aggregated ChatResult including reasoning content, merged tool calls, finish reason,
// usage, and any settled X-Gateway-Cost-Micros HTTP trailer.
func (c *Client) StreamChatWithMessages(ctx context.Context, req ChatRequest, onDelta func(delta string) error, opts ...RequestOption) (*ChatResult, error) {
	req.ExtraParams = maps.Clone(req.ExtraParams)
	req.Metadata = maps.Clone(req.Metadata)
	req.Messages = slices.Clone(req.Messages)
	req.Tools = slices.Clone(req.Tools)
	req.Stream = true
	for _, opt := range opts {
		if opt != nil {
			opt(&req)
		}
	}

	bodyBytes, err := json.Marshal(buildChatWireRequest(req, true))
	if err != nil {
		return nil, err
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

	if resp.StatusCode != http.StatusOK {
		b := ReadErrorBody(resp.Body)
		return nil, fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	res, err := readChatSSEStream(resp.Body, resp.Header, onDelta)
	if err == nil && res != nil && res.CostMicros == 0 && resp.Trailer != nil {
		if _, announced := resp.Trailer["X-Gateway-Cost-Micros"]; announced {
			// Drain to EOF so Go's HTTP transport populates resp.Trailer after [DONE].
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		}
		if v := strings.TrimSpace(resp.Trailer.Get("X-Gateway-Cost-Micros")); v != "" {
			res.CostMicros = parseHeaderInt64(v)
		}
	}
	return res, err
}

type chatStreamAccumulator struct {
	fullText     strings.Builder
	reasoning    strings.Builder
	toolCalls    []ToolCall
	id           string
	object       string
	created      int64
	lastModel    string
	finishReason string
	usage        UsageInfo
}

func (a *chatStreamAccumulator) buildResult(hdr http.Header) *ChatResult {
	content := a.fullText.String()
	reasoning := a.reasoning.String()
	res := &ChatResult{
		Content:          content,
		ReasoningContent: reasoning,
		ToolCalls:        a.toolCalls,
		FinishReason:     a.finishReason,
		Model:            a.lastModel,
		Usage:            a.usage,
		Raw: ChatResponse{
			ID:      a.id,
			Object:  a.object,
			Created: a.created,
			Model:   a.lastModel,
			Usage:   a.usage,
			Choices: []ChatChoice{
				{
					Index: 0,
					Message: Message{
						Role:             "assistant",
						Content:          content,
						ReasoningContent: reasoning,
						ToolCalls:        a.toolCalls,
					},
					FinishReason: a.finishReason,
				},
			},
		},
	}
	PopulateChatResultFromHeaders(res, hdr)
	if res.Raw.Provider == "" && res.Provider != "" {
		res.Raw.Provider = res.Provider
	}
	return res
}

func (a *chatStreamAccumulator) mergeToolCallDelta(delta streamToolCallDelta) {
	slot := a.resolveToolCallSlot(delta)
	tc := &a.toolCalls[slot]
	if delta.ID != "" {
		tc.ID = delta.ID
	}
	if delta.Type != "" {
		tc.Type = delta.Type
	}
	if delta.Function.Name != "" && tc.Function.Name == "" {
		tc.Function.Name = delta.Function.Name
	}
	if delta.Function.Arguments != "" {
		tc.Function.Arguments += delta.Function.Arguments
	}
	if len(delta.ExtraContent) > 0 {
		tc.ExtraContent = mergeJSONMaps(tc.ExtraContent, delta.ExtraContent)
	}
}

func (a *chatStreamAccumulator) resolveToolCallSlot(delta streamToolCallDelta) int {
	if delta.Index != nil && *delta.Index >= 0 {
		idx := *delta.Index
		if idx < len(a.toolCalls) {
			return idx
		}
		// Guard against pathological sparse indices from an untrusted upstream.
		if idx <= len(a.toolCalls)+64 {
			for len(a.toolCalls) <= idx {
				a.toolCalls = append(a.toolCalls, ToolCall{})
			}
			return idx
		}
	}
	if delta.ID != "" {
		for i := range a.toolCalls {
			if a.toolCalls[i].ID == delta.ID {
				return i
			}
		}
	}
	a.toolCalls = append(a.toolCalls, ToolCall{})
	return len(a.toolCalls) - 1
}

func mergeJSONMaps(dst, src map[string]any) map[string]any {
	if dst == nil {
		dst = make(map[string]any, len(src))
	}
	for k, v := range src {
		if srcSub, ok := v.(map[string]any); ok {
			var dstSub map[string]any
			if existing, exists := dst[k].(map[string]any); exists {
				dstSub = existing
			}
			dst[k] = mergeJSONMaps(dstSub, srcSub)
			continue
		}
		dst[k] = cloneJSONValue(v)
	}
	return dst
}

func cloneJSONValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		if typed == nil {
			return map[string]any(nil)
		}
		return mergeJSONMaps(nil, typed)
	case []any:
		if typed == nil {
			return []any(nil)
		}
		cp := make([]any, len(typed))
		for i, elem := range typed {
			cp[i] = cloneJSONValue(elem)
		}
		return cp
	default:
		return v
	}
}

func readChatSSEStream(body io.Reader, hdr http.Header, onDelta func(delta string) error) (*ChatResult, error) {
	var acc chatStreamAccumulator

	scanner := bufio.NewScanner(body)
	bufPtr := getClientScannerBuf()
	defer putClientScannerBuf(bufPtr)
	scanner.Buffer((*bufPtr)[:0], 2*1024*1024)
	for scanner.Scan() {
		payload, ok, done := nextSSEDataPayload(scanner.Text())
		if done {
			break
		}
		if !ok {
			continue
		}
		var frame streamChunkFrame
		if err := json.Unmarshal([]byte(payload), &frame); err != nil {
			continue
		}
		if errCode, errMsg, hasErr := ParseStreamSSEErrorFrame(frame.Error); hasErr {
			return acc.buildResult(hdr), fmt.Errorf("gateway stream error (%s): %s", errCode, errMsg)
		}
		acc.recordFrameMeta(&frame)
		if err := applyStreamChunkDeltas(&frame, &acc, onDelta); err != nil {
			return nil, err
		}
	}

	return acc.buildResult(hdr), scanner.Err()
}

func (a *chatStreamAccumulator) recordFrameMeta(frame *streamChunkFrame) {
	if frame.ID != "" {
		a.id = frame.ID
	}
	if frame.Object != "" {
		a.object = frame.Object
	}
	if frame.Created != 0 {
		a.created = frame.Created
	}
	if frame.Model != "" {
		a.lastModel = frame.Model
	}
	if frame.Usage != nil {
		a.usage = *frame.Usage
	}
}

func applyStreamChunkDeltas(frame *streamChunkFrame, acc *chatStreamAccumulator, onDelta func(delta string) error) error {
	for _, ch := range frame.Choices {
		if ch.Delta.ReasoningContent != "" {
			acc.reasoning.WriteString(ch.Delta.ReasoningContent)
		}
		for _, tc := range ch.Delta.ToolCalls {
			acc.mergeToolCallDelta(tc)
		}
		if ch.FinishReason != nil && *ch.FinishReason != "" && ch.Index == 0 {
			acc.finishReason = *ch.FinishReason
		}
		if ch.Delta.Content == "" {
			continue
		}
		acc.fullText.WriteString(ch.Delta.Content)
		if onDelta != nil {
			if err := onDelta(ch.Delta.Content); err != nil {
				return err
			}
		}
	}
	return nil
}

func nextSSEDataPayload(rawLine string) (payload string, ok bool, done bool) {
	line := strings.TrimSpace(rawLine)
	rest, hasPrefix := strings.CutPrefix(line, "data:")
	if !hasPrefix {
		return "", false, false
	}
	payload = strings.TrimSpace(rest)
	if payload == "[DONE]" {
		return "", false, true
	}
	return payload, true, false
}

// StreamResponse executes a streaming OpenAI Responses API call via `POST /v1/responses` (`stream: true`).
func (c *Client) StreamResponse(ctx context.Context, req ResponseRequest, onDelta func(delta string) error) (*ResponseOutput, error) {
	req.Stream = true
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal response stream request: %w", err)
	}
	rawFinal, fullText, err := c.streamResponsesSSE(ctx, bodyBytes, onDelta)
	if err != nil {
		return nil, err
	}
	finalResp := &ResponseOutput{
		Object: "response",
		Status: "completed",
		Model:  req.Model,
	}
	if len(rawFinal) > 0 {
		if err := json.Unmarshal(rawFinal, finalResp); err != nil {
			return nil, fmt.Errorf("decode final response payload: %w", err)
		}
	}
	if len(finalResp.Output) == 0 && fullText != "" {
		finalResp.Output = []ResponseOutputItem{
			{
				Type:   "message",
				Status: "completed",
				Role:   "assistant",
				Content: []ResponseContentPart{
					{Type: "output_text", Text: fullText},
				},
			},
		}
	}
	return finalResp, nil
}

type responseSSEEvent struct {
	Type     string          `json:"type"`
	Delta    string          `json:"delta"`
	Response json.RawMessage `json:"response"`
	Error    *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	} `json:"error"`
}

func (c *Client) streamResponsesSSE(ctx context.Context, bodyBytes []byte, onDelta func(delta string) error) (json.RawMessage, string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/responses", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient().Do(httpReq)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		b := ReadErrorBody(resp.Body)
		return nil, "", fmt.Errorf("gateway stream error (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return readResponsesSSEBody(resp.Body, onDelta)
}

func readResponsesSSEBody(body io.Reader, onDelta func(delta string) error) (json.RawMessage, string, error) {
	var fullText strings.Builder
	var rawFinal json.RawMessage

	scanner := bufio.NewScanner(body)
	bufPtr := getClientScannerBuf()
	defer putClientScannerBuf(bufPtr)
	scanner.Buffer((*bufPtr)[:0], 2*1024*1024)
	for scanner.Scan() {
		payload, ok, done := nextSSEDataPayload(scanner.Text())
		if done {
			break
		}
		if !ok {
			continue
		}
		var ev responseSSEEvent
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			continue
		}
		if ev.Error != nil && ev.Error.Message != "" {
			return nil, "", fmt.Errorf("gateway stream error (%s): %s", ev.Error.Code, ev.Error.Message)
		}
		if ev.Delta != "" {
			fullText.WriteString(ev.Delta)
			if onDelta != nil {
				if err := onDelta(ev.Delta); err != nil {
					return nil, "", err
				}
			}
		}
		if len(ev.Response) > 0 && string(ev.Response) != "null" {
			rawFinal = ev.Response
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, "", err
	}
	return rawFinal, fullText.String(), nil
}

// ParseStreamSSEErrorFrame decodes an inline SSE `"error"` payload into code and message.
func ParseStreamSSEErrorFrame(raw json.RawMessage) (code string, msg string, ok bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", false
	}
	code = "stream_error"
	msg = string(trimmed)
	var errObj struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	}
	if unmarshalErr := json.Unmarshal(trimmed, &errObj); unmarshalErr == nil && (errObj.Message != "" || errObj.Code != "" || errObj.Type != "") {
		if errObj.Code != "" {
			code = errObj.Code
		} else if errObj.Type != "" {
			code = errObj.Type
		}
		if errObj.Message != "" {
			msg = errObj.Message
		}
	}
	return code, msg, true
}

// PopulateChatResultFromHeaders unpacks GoRoute `X-Gateway-*` telemetry headers onto res.
func PopulateChatResultFromHeaders(res *ChatResult, hdr http.Header) {
	if res == nil || hdr == nil {
		return
	}
	applyIdentityAndCacheHeaders(res, hdr)
	applyGuardrailAndRoutingHeaders(res, hdr)
	applyCostAndDeploymentHeaders(res, hdr)
}

func applyIdentityAndCacheHeaders(res *ChatResult, hdr http.Header) {
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Provider")); v != "" {
		res.Provider = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Model")); v != "" {
		res.Model = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Request-Id")); v != "" {
		res.RequestID = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cache")); v != "" {
		res.CacheStatus = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cache-Type")); v != "" {
		res.CacheType = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cache-Similarity")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f > 0 && f <= 1.0 {
			res.CacheSimilarity = f
		}
	}
}

func applyGuardrailAndRoutingHeaders(res *ChatResult, hdr http.Header) {
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Guardrail-Action")); v != "" {
		res.GuardrailAction = v
		if strings.EqualFold(v, "redact") {
			res.GuardrailRedacted = true
		}
	}
	if strings.EqualFold(strings.TrimSpace(hdr.Get("X-Gateway-Output-Redacted")), "true") {
		res.GuardrailRedacted = true
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Pricing-Status")); v != "" {
		res.PricingStatus = v
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Route-Reason")); v != "" {
		res.RouteReason = v
	}
	if strings.EqualFold(strings.TrimSpace(hdr.Get("X-Gateway-Fallback-Attempted")), "true") {
		res.FallbackAttempted = true
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Tier-Stepdowns")); v != "" {
		res.TierStepdowns = parseHeaderNonNegInt(v)
	}
	if strings.EqualFold(strings.TrimSpace(hdr.Get("X-Gateway-Stream-Continued")), "true") {
		res.StreamContinued = true
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Fallback-Reason")); v != "" {
		res.FallbackReason = v
	} else if (res.FallbackAttempted || res.TierStepdowns > 0) && res.RouteReason != "" {
		res.FallbackReason = res.RouteReason
	}
}

func applyCostAndDeploymentHeaders(res *ChatResult, hdr http.Header) {
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Cost-Micros")); v != "" {
		res.CostMicros = parseHeaderInt64(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Routing-Micros")); v != "" {
		res.RoutingMicros = parseHeaderInt64(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Retry-Count")); v != "" {
		res.RetryCount = parseHeaderNonNegInt(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Dropped-Params")); v != "" {
		res.DroppedParams = parseDroppedParamsHeader(v)
	}
	if v := strings.TrimSpace(hdr.Get("X-Gateway-Deployment-Id")); v != "" {
		res.WinningDeployment = v
	} else if res.WinningDeployment == "" {
		res.WinningDeployment = deriveWinningDeployment(res.Provider, res.Model)
	}
}

func parseDroppedParamsHeader(raw string) []string {
	var dropped []string
	for part := range strings.SplitSeq(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			dropped = append(dropped, p)
		}
	}
	return dropped
}

func deriveWinningDeployment(provider, model string) string {
	switch {
	case model != "" && strings.Contains(model, "/"):
		return model
	case provider != "" && model != "":
		return provider + "/" + model
	case model != "":
		return model
	default:
		return provider
	}
}

func parseHeaderInt64(v string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n
}

func parseHeaderNonNegInt(v string) int {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 || n > math.MaxInt32 {
		return 0
	}
	return int(n)
}
