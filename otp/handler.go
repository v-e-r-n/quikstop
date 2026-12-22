package otp

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// SuccessCallback is triggered when a code is successfully verified.
// Use this to issue JWTs, establish session cookies, or log in users.
type SuccessCallback func(w http.ResponseWriter, r *http.Request, recipient string)

// Handler provides pre-built http.HandlerFunc wrappers for the OTP flows.
type Handler struct {
	keeper    *Keeper
	onSuccess SuccessCallback
}

// NewHandler creates a new HTTP Handler instance.
func NewHandler(keeper *Keeper, onSuccess SuccessCallback) *Handler {
	return &Handler{
		keeper:    keeper,
		onSuccess: onSuccess,
	}
}

// KnockRequest defines the incoming JSON payload for requesting a code.
type KnockRequest struct {
	Recipient string `json:"recipient"`
	Email     string `json:"email"` // fallback convenient key
	Phone     string `json:"phone"` // fallback convenient key
}

// VerifyRequest defines the incoming JSON payload for verifying a code.
type VerifyRequest struct {
	Recipient string `json:"recipient"`
	Email     string `json:"email"`
	Phone     string `json:"phone"`
	Code      string `json:"code"`
}

// Knock handles the request to generate and send an OTP code.
func (h *Handler) Knock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req KnockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, "invalid request body", http.StatusBadRequest)
		return
	}

	recipient := strings.TrimSpace(req.Recipient)
	if recipient == "" {
		recipient = strings.TrimSpace(req.Email)
	}
	if recipient == "" {
		recipient = strings.TrimSpace(req.Phone)
	}

	if recipient == "" {
		h.writeError(w, "recipient is required", http.StatusBadRequest)
		return
	}

	if err := h.keeper.Knock(r.Context(), recipient); err != nil {
		if errors.Is(err, ErrInvalidRecipient) {
			h.writeError(w, "recipient is required", http.StatusBadRequest)
			return
		}
		if errors.Is(err, ErrLockedOut) {
			h.writeError(w, "locked_out", http.StatusTooManyRequests)
			return
		}
		if errors.Is(err, ErrCooldownActive) {
			h.writeError(w, "cooldown_active", http.StatusTooManyRequests)
			return
		}
		h.writeError(w, "failed to dispatch verification code", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// Verify checks the submitted code, handles errors, and executes the success callback.
func (h *Handler) Verify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, "invalid request body", http.StatusBadRequest)
		return
	}

	recipient := strings.TrimSpace(req.Recipient)
	if recipient == "" {
		recipient = strings.TrimSpace(req.Email)
	}
	if recipient == "" {
		recipient = strings.TrimSpace(req.Phone)
	}

	if recipient == "" || strings.TrimSpace(req.Code) == "" {
		h.writeError(w, "recipient and code are required", http.StatusBadRequest)
		return
	}

	ok, err := h.keeper.Verify(r.Context(), recipient, req.Code)
	if err != nil {
		if errors.Is(err, ErrInvalidRecipient) {
			h.writeError(w, "recipient and code are required", http.StatusBadRequest)
			return
		}
		if errors.Is(err, ErrLockedOut) {
			h.writeError(w, "locked_out", http.StatusTooManyRequests)
			return
		}
		if errors.Is(err, ErrInvalidCode) ||
			errors.Is(err, ErrMaxRetriesExceeded) ||
			errors.Is(err, ErrExpired) ||
			errors.Is(err, ErrNotFound) {
			h.writeError(w, "invalid_code", http.StatusUnauthorized)
			return
		}
		h.writeError(w, "verification error", http.StatusInternalServerError)
		return
	}

	if !ok {
		h.writeError(w, "invalid_code", http.StatusUnauthorized)
		return
	}

	// Code was verified successfully! Trigger the callback with normalized recipient.
	if h.onSuccess != nil {
		h.onSuccess(w, r, normalizeRecipient(recipient))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "verified"})
}

func (h *Handler) writeError(w http.ResponseWriter, message string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
