package gateway

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuditM17StreamingTransferAndResponseBound(t *testing.T) {
	const uploadSize = 8 << 20
	largeContent := bytes.Repeat([]byte("x"), maxOrdinaryResponseBytes+1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/files":
			reader, err := r.MultipartReader()
			if err != nil {
				t.Errorf("multipart reader: %v", err)
				return
			}
			var n int64
			for {
				part, err := reader.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Errorf("multipart part: %v", err)
					return
				}
				if part.FormName() == "file" {
					n, err = io.Copy(io.Discard, part)
					if err != nil {
						t.Errorf("file stream: %v", err)
						return
					}
				}
			}
			if n != uploadSize {
				t.Errorf("streaming upload size=%d err=%v", n, err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"file-m17","object":"file"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/files/file-m17/content":
			_, _ = w.Write(largeContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := NewClient(server.URL, "sk-gw-synthetic-m17")

	file, err := client.UploadFileStream(context.Background(), FileUploadRequest{
		FileName: "large.bin", Purpose: "assistants", Content: strings.NewReader(strings.Repeat("x", uploadSize)),
	})
	if err != nil || file.ID != "file-m17" {
		t.Fatalf("streaming upload failed: %+v, %v", file, err)
	}
	if _, err := client.GetFileContent(context.Background(), "file-m17"); err == nil || !strings.Contains(err.Error(), "streaming API") {
		t.Fatalf("ordinary response limit was not enforced: %v", err)
	}
	n, err := client.DownloadFileTo(context.Background(), "file-m17", io.Discard)
	if err != nil || n != int64(len(largeContent)) {
		t.Fatalf("streaming download bytes=%d err=%v", n, err)
	}
}

func TestAuditM17CloseContext(t *testing.T) {
	client, err := New(WithSilentLogs())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.CloseContext(ctx); err != nil {
		t.Fatalf("bounded embedded close failed: %v", err)
	}
}
