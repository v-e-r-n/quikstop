package events

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// formatSSEDataFrame formats an arbitrary payload as a valid SSE data frame,
// normalizing CRLF/CR to LF and prefixing every line with "data: " to prevent
// multi-line SSE field injection (event:, id:, retry:).
func formatSSEDataFrame(data []byte) string {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	var sb strings.Builder
	sb.Grow(len(s) + len(lines)*6 + 2)
	for _, line := range lines {
		sb.WriteString("data: ")
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	sb.WriteByte('\n')
	return sb.String()
}

const defaultSSEWriteTimeout = 10 * time.Second

// SSEConfig holds configuration settings for the Server-Sent Events handler.
type SSEConfig struct {
	HeartbeatInterval time.Duration
	// WriteTimeout bounds each individual SSE write+flush so stalled/half-open clients
	// cannot pin handler goroutines indefinitely. Defaults to 10 seconds.
	WriteTimeout time.Duration
	// ContextExtractor verifies the request context and returns ClientSession authentication details.
	ContextExtractor func(r *http.Request) (ClientSession, error)
}

// NewSSEHandler returns an http.HandlerFunc that handles SSE connections.
func NewSSEHandler(sm *StreamManager, cfg SSEConfig) http.HandlerFunc {
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 30 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = defaultSSEWriteTimeout
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg.ContextExtractor == nil {
			http.Error(w, "sse authentication extractor not configured", http.StatusInternalServerError)
			return
		}
		session, err := cfg.ContextExtractor(r)
		if err != nil || session.ClientID == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// Verify streaming support before registering connection or setting SSE headers
		if _, ok := w.(http.Flusher); !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}

		conn := sm.Connect(session)
		if conn == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		defer sm.Disconnect(conn.ID)

		rc := http.NewResponseController(w)
		writeChunk := func(format string, args ...any) error {
			_ = rc.SetWriteDeadline(time.Now().Add(cfg.WriteTimeout))
			if _, err := fmt.Fprintf(w, format, args...); err != nil {
				return err
			}
			if err := rc.Flush(); err != nil {
				return err
			}
			// Clear deadline while idle waiting for the next event or heartbeat so
			// long-lived SSE streams are not terminated by a server-level WriteTimeout.
			_ = rc.SetWriteDeadline(time.Time{})
			return nil
		}

		// Set headers required for Server-Sent Events
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no") // Disable buffering for Nginx if proxying

		// Send initial open event
		if err := writeChunk("event: open\ndata: {\"status\":\"connected\",\"conn_id\":\"%s\"}\n\n", conn.ID); err != nil {
			return
		}

		heartbeatTicker := time.NewTicker(cfg.HeartbeatInterval)
		defer heartbeatTicker.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-heartbeatTicker.C:
				if err := writeChunk(": ping\n\n"); err != nil {
					return
				}
			case data, ok := <-conn.Channel:
				if !ok {
					return
				}
				if err := writeChunk("%s", formatSSEDataFrame(data)); err != nil {
					return
				}
			}
		}
	}
}
