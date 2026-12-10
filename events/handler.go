package events

import (
	"fmt"
	"net/http"
	"time"
)

// SSEConfig holds configuration settings for the Server-Sent Events handler.
type SSEConfig struct {
	HeartbeatInterval time.Duration
	// ContextExtractor verifies the request context and returns ClientSession authentication details.
	ContextExtractor  func(r *http.Request) (ClientSession, error)
}

// NewSSEHandler returns an http.HandlerFunc that handles SSE connections.
func NewSSEHandler(sm *StreamManager, cfg SSEConfig) http.HandlerFunc {
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 30 * time.Second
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
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}

		// Set headers required for Server-Sent Events
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no") // Disable buffering for Nginx if proxying

		conn := sm.Connect(session)
		defer sm.Disconnect(conn.ID)

		// Send initial open event
		if _, err := fmt.Fprintf(w, "event: open\ndata: {\"status\":\"connected\",\"conn_id\":\"%s\"}\n\n", conn.ID); err != nil {
			return
		}
		flusher.Flush()

		heartbeatTicker := time.NewTicker(cfg.HeartbeatInterval)
		defer heartbeatTicker.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-heartbeatTicker.C:
				if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
					return
				}
				flusher.Flush()
			case data, ok := <-conn.Channel:
				if !ok {
					return
				}
				if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	}
}
