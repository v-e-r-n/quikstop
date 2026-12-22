package httputil

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// MaxJSONBodyBytes is the default maximum request body size read by DecodeJSON (1 MiB).
const MaxJSONBodyBytes = 1 << 20

var (
	// ErrNilRequestBody is returned by DecodeJSON when r or r.Body is nil.
	ErrNilRequestBody = errors.New("httputil: request body is nil")
	// ErrBodyTooLarge is returned by DecodeJSON when the request body exceeds MaxJSONBodyBytes.
	ErrBodyTooLarge = errors.New("httputil: request body exceeds maximum allowed size")
	// ErrTrailingJSON is returned by DecodeJSON when unexpected data follows the first JSON value.
	ErrTrailingJSON = errors.New("httputil: unexpected trailing data after JSON payload")
)

// ErrorPayload represents a standardized JSON error response.
type ErrorPayload struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

// JSON marshals data to JSON before committing headers, then writes the response with status.
func JSON(w http.ResponseWriter, status int, data any) error {
	if data == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		return nil
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, err = w.Write(append(b, '\n'))
	return err
}

// Error writes a standardized JSON error response with the provided status code and error code/message.
func Error(w http.ResponseWriter, status int, code string, message ...string) error {
	payload := ErrorPayload{Error: code}
	if len(message) > 0 && message[0] != "" {
		payload.Message = message[0]
	}
	return JSON(w, status, payload)
}

// DecodeJSON decodes a single JSON value from the request body into target, enforcing
// MaxJSONBodyBytes and rejecting trailing tokens or nil bodies.
func DecodeJSON(r *http.Request, target any) error {
	if r == nil || r.Body == nil {
		return ErrNilRequestBody
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxJSONBodyBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxJSONBodyBytes {
		return ErrBodyTooLarge
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return ErrTrailingJSON
	}
	return nil
}
