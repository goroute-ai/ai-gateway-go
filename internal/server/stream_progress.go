package server

import (
	"net/http"
	"time"
)

// progressDeadlineWriter refreshes the inbound HTTP write deadline only when SSE
// progress is committed. It does not add an absolute lifetime to active streams.
func (s *GatewayServer) streamWriteTimeout() time.Duration {
	if s == nil || s.cfg == nil {
		return 0
	}
	return s.cfg.Server.WriteTimeout
}

type progressDeadlineWriter struct {
	http.ResponseWriter
	timeout time.Duration
	now     func() time.Time
}

func newProgressDeadlineWriter(w http.ResponseWriter, timeout time.Duration) http.ResponseWriter {
	if timeout <= 0 {
		return w
	}
	if _, ok := w.(http.Flusher); !ok {
		return w
	}
	return &progressDeadlineWriter{ResponseWriter: w, timeout: timeout, now: time.Now}
}

func (w *progressDeadlineWriter) refreshDeadline() {
	if w.timeout <= 0 {
		return
	}
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(w.now().Add(w.timeout))
}

func (w *progressDeadlineWriter) WriteHeader(status int) {
	w.refreshDeadline()
	w.ResponseWriter.WriteHeader(status)
}

func (w *progressDeadlineWriter) Write(p []byte) (int, error) {
	w.refreshDeadline()
	return w.ResponseWriter.Write(p)
}

func (w *progressDeadlineWriter) Flush() {
	w.refreshDeadline()
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *progressDeadlineWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
