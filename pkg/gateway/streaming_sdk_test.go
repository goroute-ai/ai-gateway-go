package gateway_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
)

func TestUploadFileStreamAndDownloadFileToWriter(t *testing.T) {
	payload := bytes.Repeat([]byte("streamed-file-content-"), 4096)

	var gotUpload []byte
	var gotPurpose string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/files":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("parse multipart: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gotPurpose = r.FormValue("purpose")
			file, _, err := r.FormFile("file")
			if err != nil {
				t.Errorf("form file: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer file.Close()
			gotUpload, _ = io.ReadAll(file)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":"file_streamed","filename":"stream.bin","purpose":"batch","bytes":123}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/content"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := gateway.NewClient(srv.URL, "sk-test")
	ctx := context.Background()

	file, err := client.UploadFileStream(ctx, "stream.bin", "batch", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("UploadFileStream: %v", err)
	}
	if file.ID != "file_streamed" || file.Filename != "stream.bin" || file.Purpose != "batch" {
		t.Fatalf("unexpected file object: %+v", file)
	}
	if gotPurpose != "batch" {
		t.Fatalf("expected purpose batch, got %q", gotPurpose)
	}
	if !bytes.Equal(gotUpload, payload) {
		t.Fatalf("uploaded payload mismatch: got %d bytes want %d", len(gotUpload), len(payload))
	}

	var download bytes.Buffer
	n, err := client.DownloadFileToWriter(ctx, file.ID, &download)
	if err != nil {
		t.Fatalf("DownloadFileToWriter: %v", err)
	}
	if n != int64(len(payload)) || !bytes.Equal(download.Bytes(), payload) {
		t.Fatalf("download mismatch: n=%d want=%d", n, len(payload))
	}

	rc, err := client.OpenFileContent(ctx, file.ID)
	if err != nil {
		t.Fatalf("OpenFileContent: %v", err)
	}
	raw, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || !bytes.Equal(raw, payload) {
		t.Fatalf("OpenFileContent mismatch: err=%v bytes=%d", readErr, len(raw))
	}
}

func TestOrdinaryResponseIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"`+strings.Repeat("x", 256)+`"}`)
	}))
	defer srv.Close()

	client, err := gateway.New(
		gateway.WithRemote(srv.URL, "sk-test"),
		gateway.WithMaxResponseBytes(32),
	)
	if err != nil {
		t.Fatalf("New remote client: %v", err)
	}

	_, err = client.GetFile(context.Background(), "file_1")
	if !errors.Is(err, gateway.ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestEmbeddedStreamChatWithMessages_ToolsThoughtSigAndCostTrailer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Add("Trailer", "X-Gateway-Cost-Micros")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Gateway-Provider", "gemini")
		w.Header().Set("X-Gateway-Pricing-Status", "verified")
		w.WriteHeader(http.StatusOK)

		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("expected http.Flusher")
			return
		}
		frames := []string{
			`{"id":"chatcmpl-1","object":"chat.completion.chunk","model":"gemini-3.5-flash-lite","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"Checking weather.","content":"One moment."}}]}`,
			`{"id":"chatcmpl-1","object":"chat.completion.chunk","model":"gemini-3.5-flash-lite","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Tokyo\"}"},"extra_content":{"google":{"thought_signature":"sig_abc"}}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`,
		}
		for _, f := range frames {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", f)
			flusher.Flush()
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
		w.Header().Set("X-Gateway-Cost-Micros", "1234")
	}))
	defer srv.Close()

	client, err := gateway.New(gateway.WithRemote(srv.URL, "sk-test"))
	if err != nil {
		t.Fatalf("New remote client: %v", err)
	}

	var streamed strings.Builder
	res, err := client.StreamChatWithMessages(
		t.Context(),
		gateway.ChatRequest{
			Model: "fast",
			Messages: []gateway.Message{
				{Role: "system", Content: "Be concise."},
				{Role: "user", Content: "Weather in Tokyo?"},
			},
		},
		func(delta string) error {
			streamed.WriteString(delta)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("StreamChatWithMessages: %v", err)
	}
	if streamed.String() != "One moment." || res.Content != "One moment." {
		t.Fatalf("unexpected content: streamed=%q res=%q", streamed.String(), res.Content)
	}
	if res.ReasoningContent != "Checking weather." {
		t.Fatalf("unexpected reasoning content: %q", res.ReasoningContent)
	}
	if res.FinishReason != "tool_calls" {
		t.Fatalf("unexpected finish reason: %q", res.FinishReason)
	}
	if res.CostMicros != 1234 {
		t.Fatalf("expected trailer CostMicros=1234, got %d", res.CostMicros)
	}
	if len(res.ToolCalls) != 1 || res.ToolCalls[0].Function.Name != "get_weather" {
		t.Fatalf("unexpected tool calls: %+v", res.ToolCalls)
	}
	g, ok := res.ToolCalls[0].ExtraContent["google"].(map[string]any)
	if !ok || g["thought_signature"] != "sig_abc" {
		t.Fatalf("expected google.thought_signature=sig_abc, got %+v", res.ToolCalls[0].ExtraContent)
	}
}
