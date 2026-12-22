package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/pkg/adminaccess"
	"github.com/jk-zhang-meta/berth/internal/pkg/response"
	middleware2 "github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
)

// BerthFingerprintHandler serves per-account Dubias (lmfpd) model fingerprint diagnostics.
type BerthFingerprintHandler struct {
	svc      *service.BerthFingerprintService
	stewards *service.StewardStore
}

func NewBerthFingerprintHandler(svc *service.BerthFingerprintService, stewards *service.StewardStore) *BerthFingerprintHandler {
	return &BerthFingerprintHandler{
		svc:      svc,
		stewards: stewards,
	}
}

func isUnrestrictedAdmin(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	// Restricted scoped admin keys are explicitly denied by default on fingerprint routes.
	if adminaccess.RestrictedFromContext(c.Request.Context()) != nil {
		return false
	}
	if role, ok := middleware2.GetUserRoleFromContext(c); ok && role == service.RoleAdmin {
		return true
	}
	if adminaccess.FromContext(c.Request.Context()) != nil {
		return true
	}
	return false
}

func (h *BerthFingerprintHandler) requireAccountAuthorized(c *gin.Context, accountID int64) (*int64, bool) {
	if c == nil || c.Request == nil {
		response.Forbidden(c, "forbidden")
		return nil, false
	}
	if adminaccess.RestrictedFromContext(c.Request.Context()) != nil {
		response.Forbidden(c, "restricted admin keys are not authorized for model fingerprint operations")
		return nil, false
	}
	var actorID *int64
	if subject, ok := middleware2.GetAuthSubjectFromContext(c); ok && subject.UserID > 0 {
		uid := subject.UserID
		actorID = &uid
	}
	if isUnrestrictedAdmin(c) {
		return actorID, true
	}
	if actorID == nil || h.stewards == nil || !h.stewards.OwnsAccount(c.Request.Context(), accountID, *actorID) {
		response.Forbidden(c, "not your account")
		return nil, false
	}
	return actorID, true
}

// GetBankStatus returns the currently loaded Dubias reference bank status & reference model list.
// GET /accounts/fingerprint/bank
func (h *BerthFingerprintHandler) GetBankStatus(c *gin.Context) {
	if adminaccess.RestrictedFromContext(c.Request.Context()) != nil {
		response.Forbidden(c, "restricted admin keys are not authorized for model fingerprint operations")
		return
	}
	if !isUnrestrictedAdmin(c) {
		subject, ok := middleware2.GetAuthSubjectFromContext(c)
		if !ok || subject.UserID <= 0 {
			response.Forbidden(c, "forbidden")
			return
		}
	}
	if h.svc == nil {
		response.Error(c, http.StatusServiceUnavailable, "model fingerprint service unavailable")
		return
	}
	ensure := strings.TrimSpace(c.DefaultQuery("load", "1")) != "0"
	status := h.svc.BankStatus(c.Request.Context(), ensure)
	response.Success(c, status)
}

// RefreshBank forces a verified refresh of the Dubias reference bank (admin-only route).
// POST /admin/accounts/fingerprint/bank/refresh
func (h *BerthFingerprintHandler) RefreshBank(c *gin.Context) {
	if !isUnrestrictedAdmin(c) {
		response.Forbidden(c, "admin only")
		return
	}
	if h.svc == nil {
		response.Error(c, http.StatusServiceUnavailable, "model fingerprint service unavailable")
		return
	}
	status, err := h.svc.RefreshBank(c.Request.Context())
	if err != nil {
		response.Error(c, http.StatusBadGateway, fmt.Sprintf("failed to refresh reference bank: %v", err))
		return
	}
	response.Success(c, status)
}

type runFingerprintTestRequest struct {
	ModelID        string `json:"model_id"`
	IdempotencyKey string `json:"idempotency_key"`
}

// RunAccountFingerprint streams live per-sample progress over SSE and persists the finalized result.
// POST /accounts/:id/fingerprint-tests
func (h *BerthFingerprintHandler) RunAccountFingerprint(c *gin.Context) {
	accountID, ok := parseIDParam(c)
	if !ok {
		return
	}
	actorID, allowed := h.requireAccountAuthorized(c, accountID)
	if !allowed {
		return
	}
	if h.svc == nil {
		response.Error(c, http.StatusServiceUnavailable, "model fingerprint service unavailable")
		return
	}

	var req runFingerprintTestRequest
	if c.Request.Body != nil {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			response.BadRequest(c, "invalid request payload")
			return
		}
	}
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" {
		idemKey = strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	}
	if len(idemKey) > 128 {
		response.BadRequest(c, "idempotency_key exceeds 128 characters")
		return
	}

	var sseOnce sync.Once
	sseStarted := false
	writeSSE := func(ev service.FingerprintProgressEvent) {
		sseOnce.Do(func() {
			sseStarted = true
			c.Writer.Header().Set("Content-Type", "text/event-stream")
			c.Writer.Header().Set("Cache-Control", "no-cache")
			c.Writer.Header().Set("Connection", "keep-alive")
			c.Writer.Header().Set("X-Accel-Buffering", "no")
			c.Writer.WriteHeader(http.StatusOK)
			c.Writer.Flush()
		})
		payload, err := json.Marshal(ev)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(c.Writer, "data: %s\n\n", payload)
		c.Writer.Flush()
	}

	_, err := h.svc.RunAccountFingerprint(c.Request.Context(), service.FingerprintRunRequest{
		AccountID:         accountID,
		ModelID:           strings.TrimSpace(req.ModelID),
		TriggeredByUserID: actorID,
		TriggerSource:     "manual",
		IdempotencyKey:    idemKey,
	}, writeSSE)

	if err != nil && !sseStarted {
		switch {
		case errors.Is(err, service.ErrFingerprintRunInProgress):
			response.Error(c, http.StatusConflict, err.Error())
		case errors.Is(err, service.ErrFingerprintCageQuarantined),
			errors.Is(err, service.ErrFingerprintAccountUnavailable):
			response.Error(c, http.StatusForbidden, err.Error())
		case errors.Is(err, service.ErrFingerprintUnsupportedTarget):
			response.BadRequest(c, err.Error())
		case errors.Is(err, service.ErrFingerprintAccountBusy),
			errors.Is(err, service.ErrFingerprintAccountCooldown):
			response.Error(c, http.StatusTooManyRequests, err.Error())
		default:
			response.Error(c, http.StatusServiceUnavailable, err.Error())
		}
		return
	}
}

// ListAccountFingerprints returns paginated per-account fingerprint history, optionally filtered by requested_model.
// GET /accounts/:id/fingerprint-tests
func (h *BerthFingerprintHandler) ListAccountFingerprints(c *gin.Context) {
	accountID, ok := parseIDParam(c)
	if !ok {
		return
	}
	if _, allowed := h.requireAccountAuthorized(c, accountID); !allowed {
		return
	}
	if h.svc == nil {
		response.Error(c, http.StatusServiceUnavailable, "model fingerprint service unavailable")
		return
	}

	page, pageSize := response.ParsePagination(c)
	if pageSize > 100 {
		pageSize = 100
	}
	offset := (page - 1) * pageSize
	modelFilter := strings.TrimSpace(c.Query("model_id"))
	excludeCancelled := strings.TrimSpace(c.Query("exclude_cancelled")) == "1" ||
		strings.EqualFold(strings.TrimSpace(c.Query("exclude_cancelled")), "true")

	items, total, err := h.svc.ListByAccount(c.Request.Context(), accountID, modelFilter, excludeCancelled, pageSize, offset)
	if err != nil {
		response.Error(c, http.StatusInternalServerError, "failed to load fingerprint history")
		return
	}
	response.Paginated(c, items, total, page, pageSize)
}

// DeleteAccountFingerprint removes a single fingerprint record scoped strictly to account :id.
// DELETE /accounts/:id/fingerprint-tests/:testId
func (h *BerthFingerprintHandler) DeleteAccountFingerprint(c *gin.Context) {
	accountID, ok := parseIDParam(c)
	if !ok {
		return
	}
	if _, allowed := h.requireAccountAuthorized(c, accountID); !allowed {
		return
	}
	testID, err := strconv.ParseInt(c.Param("testId"), 10, 64)
	if err != nil || testID <= 0 {
		response.BadRequest(c, "Invalid test ID")
		return
	}
	if h.svc == nil {
		response.Error(c, http.StatusServiceUnavailable, "model fingerprint service unavailable")
		return
	}
	deleted, err := h.svc.DeleteByAccountAndID(c.Request.Context(), accountID, testID)
	if err != nil {
		if errors.Is(err, service.ErrFingerprintDeleteRunning) {
			response.Error(c, http.StatusConflict, err.Error())
			return
		}
		response.Error(c, http.StatusInternalServerError, "failed to delete fingerprint test")
		return
	}
	if !deleted {
		response.NotFound(c, "fingerprint test not found")
		return
	}
	response.Success(c, gin.H{"deleted": true, "id": testID})
}
