package server

import (
	"net/http"
	"time"
)

func (s *GatewayServer) streamWriteTimeout() time.Duration {
	if s == nil || s.cfg == nil {
		return 0
	}
	if s.cfg.Providers.StreamIdleTimeout > 0 {
		return s.cfg.Providers.StreamIdleTimeout
	}
	return s.cfg.Server.WriteTimeout
}

// progressDeadlineWriter clears any pre-armed fixed HTTP write deadline before TTFT
// and refreshes the connection write deadline only when streaming progress is written.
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
	// Clear any initial fixed Server.WriteTimeout deadline while awaiting TTFT;
	// subsequent writes and flushes arm a per-progress idle write deadline.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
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

func (s *GatewayServer) withDefaultWriteDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s != nil && s.cfg != nil && s.cfg.Server.WriteTimeout > 0 {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.cfg.Server.WriteTimeout))
		}
		next.ServeHTTP(w, r)
	})
}
