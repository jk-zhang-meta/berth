package handler

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/handler/dto"
	"github.com/jk-zhang-meta/berth/internal/pkg/adminaccess"
	middleware2 "github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func TestBerthFingerprintHandler_AuthorizationMatrix(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	stewards := service.NewStewardStore(db)
	fpRepo := service.NewBerthFingerprintRepository(db)
	fpSvc := service.NewBerthFingerprintService(fpRepo, service.NewFingerprintDetectorManager(service.FingerprintDetectorOptions{}), nil, nil)
	h := NewBerthFingerprintHandler(fpSvc, stewards)

	newReq := func(method, path, body string, setup func(*gin.Context)) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := gin.New()
		r.Use(func(c *gin.Context) {
			if setup != nil {
				setup(c)
			}
			c.Next()
		})
		r.GET("/accounts/fingerprint/bank", h.GetBankStatus)
		r.POST("/admin/accounts/fingerprint/bank/refresh", h.RefreshBank)
		r.POST("/accounts/:id/fingerprint-tests", h.RunAccountFingerprint)
		r.GET("/accounts/:id/fingerprint-tests", h.ListAccountFingerprints)
		r.DELETE("/accounts/:id/fingerprint-tests/:testId", h.DeleteAccountFingerprint)
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		r.ServeHTTP(w, req)
		return w
	}

	// 1. Restricted scoped admin key MUST be denied on every fingerprint route including POST run (fail-closed H1).
	restrictedSetup := func(c *gin.Context) {
		p := &adminaccess.Principal{
			KeyID:  "scoped-key-99",
			Policy: adminaccess.Policy{FullAccess: false, Rules: []adminaccess.Rule{{Permissions: []string{"accounts.read"}}}},
		}
		c.Request = c.Request.WithContext(adminaccess.WithPrincipal(c.Request.Context(), p))
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/accounts/fingerprint/bank?load=0", ""},
		{http.MethodPost, "/admin/accounts/fingerprint/bank/refresh", ""},
		{http.MethodPost, "/accounts/10/fingerprint-tests", `{"model_id":"claude-opus-4-6"}`},
		{http.MethodGet, "/accounts/10/fingerprint-tests", ""},
		{http.MethodDelete, "/accounts/10/fingerprint-tests/5", ""},
	} {
		w := newReq(tc.method, tc.path, tc.body, restrictedSetup)
		require.Equal(t, http.StatusForbidden, w.Code, "restricted admin key must be forbidden on %s %s", tc.method, tc.path)
	}

	// 2. Non-admin steward cannot refresh reference bank (admin only).
	stewardSetup := func(c *gin.Context) {
		c.Set(string(middleware2.ContextKeyUserRole), service.RoleUser)
		c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 7})
	}
	w := newReq(http.MethodPost, "/admin/accounts/fingerprint/bank/refresh", "", stewardSetup)
	require.Equal(t, http.StatusForbidden, w.Code)

	// 3. Steward is allowed to view bank status (without network load).
	w = newReq(http.MethodGet, "/accounts/fingerprint/bank?load=0", "", stewardSetup)
	require.Equal(t, http.StatusOK, w.Code)

	// 4. Steward accessing OR triggering a run on an account they do NOT own -> 403 Forbidden.
	mock.ExpectQuery(`SELECT 1 FROM account_stewards WHERE account_id = \$1 AND user_id = \$2`).
		WithArgs(int64(20), int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"one"}))
	w = newReq(http.MethodGet, "/accounts/20/fingerprint-tests", "", stewardSetup)
	require.Equal(t, http.StatusForbidden, w.Code)

	mock.ExpectQuery(`SELECT 1 FROM account_stewards WHERE account_id = \$1 AND user_id = \$2`).
		WithArgs(int64(20), int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"one"}))
	w = newReq(http.MethodPost, "/accounts/20/fingerprint-tests", `{"model_id":"claude-opus-4-6"}`, stewardSetup)
	require.Equal(t, http.StatusForbidden, w.Code)

	// 5. Steward deleting a record on an account they DO own uses composite (id, account_id) predicate;
	// missing record -> 404 Not Found.
	mock.ExpectQuery(`SELECT 1 FROM account_stewards WHERE account_id = \$1 AND user_id = \$2`).
		WithArgs(int64(10), int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectExec(`DELETE FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2 AND status <> 'running'`).
		WithArgs(int64(55), int64(10)).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT status FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2`).
		WithArgs(int64(55), int64(10)).
		WillReturnError(sql.ErrNoRows)
	w = newReq(http.MethodDelete, "/accounts/10/fingerprint-tests/55", "", stewardSetup)
	require.Equal(t, http.StatusNotFound, w.Code)

	// 6. H-02: Deleting an active 'running' record returns 409 Conflict instead of deleting mid-flight.
	mock.ExpectQuery(`SELECT 1 FROM account_stewards WHERE account_id = \$1 AND user_id = \$2`).
		WithArgs(int64(10), int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectExec(`DELETE FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2 AND status <> 'running'`).
		WithArgs(int64(56), int64(10)).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT status FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2`).
		WithArgs(int64(56), int64(10)).
		WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow("running"))
	w = newReq(http.MethodDelete, "/accounts/10/fingerprint-tests/56", "", stewardSetup)
	require.Equal(t, http.StatusConflict, w.Code)

	// 6b. Low 1: Deleting a record that concurrently transitioned out of 'running' retries atomically -> 200 OK;
	// DB error on status lookup propagates -> 500 (never falsely 404).
	mock.ExpectQuery(`SELECT 1 FROM account_stewards WHERE account_id = \$1 AND user_id = \$2`).
		WithArgs(int64(10), int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectExec(`DELETE FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2 AND status <> 'running'`).
		WithArgs(int64(57), int64(10)).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT status FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2`).
		WithArgs(int64(57), int64(10)).
		WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow("completed"))
	mock.ExpectExec(`DELETE FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2 AND status <> 'running'`).
		WithArgs(int64(57), int64(10)).
		WillReturnResult(sqlmock.NewResult(0, 1))
	w = newReq(http.MethodDelete, "/accounts/10/fingerprint-tests/57", "", stewardSetup)
	require.Equal(t, http.StatusOK, w.Code)

	mock.ExpectQuery(`SELECT 1 FROM account_stewards WHERE account_id = \$1 AND user_id = \$2`).
		WithArgs(int64(10), int64(7)).
		WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectExec(`DELETE FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2 AND status <> 'running'`).
		WithArgs(int64(58), int64(10)).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT status FROM berth_fingerprint_tests WHERE id = \$1 AND account_id = \$2`).
		WithArgs(int64(58), int64(10)).
		WillReturnError(errors.New("db connection dropped"))
	w = newReq(http.MethodDelete, "/accounts/10/fingerprint-tests/58", "", stewardSetup)
	require.Equal(t, http.StatusInternalServerError, w.Code)

	// 6c. Unknown-length (chunked, ContentLength = -1) POST body is still bound and validated.
	adminSetup := func(c *gin.Context) {
		c.Set(string(middleware2.ContextKeyUserRole), service.RoleAdmin)
		c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 1})
	}
	wChunked := httptest.NewRecorder()
	rChunked := gin.New()
	rChunked.Use(func(c *gin.Context) { adminSetup(c); c.Next() })
	rChunked.POST("/accounts/:id/fingerprint-tests", h.RunAccountFingerprint)
	chunkedReq := httptest.NewRequest(http.MethodPost, "/accounts/10/fingerprint-tests", io.NopCloser(strings.NewReader(`{invalid-json`)))
	chunkedReq.ContentLength = -1
	chunkedReq.Header.Set("Content-Type", "application/json")
	rChunked.ServeHTTP(wChunked, chunkedReq)
	require.Equal(t, http.StatusBadRequest, wChunked.Code)

	// 7. Unrestricted admin allowed to list history on any account, including exclude_cancelled=1 filter.
	mock.ExpectQuery(`SELECT COUNT\(\*\) FROM berth_fingerprint_tests WHERE account_id = \$1 AND status <> 'cancelled'`).
		WithArgs(int64(10)).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(int64(0)))
	mock.ExpectQuery(`FROM berth_fingerprint_tests WHERE account_id = \$1 AND status <> 'cancelled'`).
		WithArgs(int64(10), 20, 0).
		WillReturnRows(sqlmock.NewRows([]string{"id"}))
	w = newReq(http.MethodGet, "/accounts/10/fingerprint-tests?exclude_cancelled=1", "", adminSetup)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestAccountListItemFromAccount_PropagatesLatestFingerprint(t *testing.T) {
	now := time.Now().UTC()
	conf := 0.96
	full := &dto.Account{
		ID: 12,
		LatestFingerprint: &service.AccountFingerprintSummary{
			ID:                   77,
			Status:               "completed",
			RequestedModel:       "claude-opus-4-6",
			PredictedModel:       "claude-opus-4.6",
			PredictedDisplayName: "claude-opus-4.6",
			Verdict:              service.FingerprintVerdictMatched,
			Confidence:           &conf,
			ModelInBank:          true,
			CreatedAt:            now,
			UpdatedAt:            now,
		},
	}
	lite := dto.AccountListItemFromAccount(full)
	require.NotNil(t, lite)
	require.NotNil(t, lite.LatestFingerprint)
	require.Equal(t, int64(77), lite.LatestFingerprint.ID)
	require.Equal(t, service.FingerprintVerdictMatched, lite.LatestFingerprint.Verdict)
	_ = context.Background()
}

type cooldownPreflightProbeStub struct{}

func (cooldownPreflightProbeStub) Run(_ context.Context, _ service.TextProbeInput) (*service.TextProbeResult, error) {
	return nil, errors.New("Run must not be called when PreflightCheck rejects cooldown")
}

func (cooldownPreflightProbeStub) PreflightCheck(_ context.Context, _ int64) error {
	return service.ErrFingerprintAccountCooldown
}

func TestBerthFingerprintHandler_M7_CooldownReturnsHTTP429BeforeSSE(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	fpRepo := service.NewBerthFingerprintRepository(db)
	fpSvc := service.NewBerthFingerprintService(fpRepo, service.NewFingerprintDetectorManager(service.FingerprintDetectorOptions{}), cooldownPreflightProbeStub{}, nil)
	h := NewBerthFingerprintHandler(fpSvc, service.NewStewardStore(db))

	w := httptest.NewRecorder()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(string(middleware2.ContextKeyUserRole), service.RoleAdmin)
		c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 1})
		c.Next()
	})
	r.POST("/accounts/:id/fingerprint-tests", h.RunAccountFingerprint)

	req := httptest.NewRequest(http.MethodPost, "/accounts/42/fingerprint-tests", strings.NewReader(`{"model_id":"claude-opus-4-6"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusTooManyRequests, w.Code, "cooldown account must return HTTP 429 before committing SSE 200")
	require.NotContains(t, w.Header().Get("Content-Type"), "text/event-stream")
	require.NoError(t, mock.ExpectationsWereMet())
}
