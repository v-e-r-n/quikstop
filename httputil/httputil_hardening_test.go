package httputil_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/v-e-r-n/quikstop/httputil"
)

func TestDecodeJSON_Hardening(t *testing.T) {
	var dst map[string]any

	if err := httputil.DecodeJSON(nil, &dst); !errors.Is(err, httputil.ErrNilRequestBody) {
		t.Fatalf("expected ErrNilRequestBody for nil request, got %v", err)
	}

	reqNilBody := &http.Request{}
	if err := httputil.DecodeJSON(reqNilBody, &dst); !errors.Is(err, httputil.ErrNilRequestBody) {
		t.Fatalf("expected ErrNilRequestBody for nil body, got %v", err)
	}

	reqTrailing := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":1}{"a":2}`))
	if err := httputil.DecodeJSON(reqTrailing, &dst); !errors.Is(err, httputil.ErrTrailingJSON) {
		t.Fatalf("expected ErrTrailingJSON for concatenated objects, got %v", err)
	}

	oversize := `{"pad":"` + strings.Repeat("a", httputil.MaxJSONBodyBytes) + `"}`
	reqBig := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(oversize))
	if err := httputil.DecodeJSON(reqBig, &dst); !errors.Is(err, httputil.ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge for oversized payload, got %v", err)
	}
}

func TestJSON_MarshalErrorDoesNotCommitHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	// Channels cannot be marshaled to JSON.
	err := httputil.JSON(rec, http.StatusCreated, make(chan int))
	if err == nil {
		t.Fatal("expected marshal error, got nil")
	}
	if rec.Flushed || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
		t.Fatalf("expected no headers/body written on marshal error, got ct=%q body=%q", rec.Header().Get("Content-Type"), rec.Body.String())
	}
}
