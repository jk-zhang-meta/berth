package admin

import (
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/pkg/adminaccess"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/jk-zhang-meta/berth/internal/pkg/response"
	"github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
)

const PersonalAccountScopeHeader = "X-Berth-Account-Scope"

// isPersonalAccountScope reports whether the caller explicitly invoked a
// personal-scope (/accounts) mutation via query parameter (?scope=personal) or
// header (X-Berth-Account-Scope: personal). Even platform admins operating from
// personal scope must not silently bind newly created accounts into shared
// <platform>-default pool groups.
func isPersonalAccountScope(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(c.Query("scope")), "personal") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(c.GetHeader(PersonalAccountScopeHeader)), "personal") {
		return true
	}
	return false
}

// Account and proxy handlers are shared by authenticated user and administrator
// routes. Every helper below is strictly fail-closed: missing role context,
// invalid auth subject, or a nil StewardStore always denies non-admin callers.

func isAdminCaller(c *gin.Context) bool {
	if c == nil {
		return false
	}
	role, ok := middleware.GetUserRoleFromContext(c)
	if ok && role == service.RoleAdmin {
		return true
	}
	if c.Request != nil && adminaccess.FromContext(c.Request.Context()) != nil {
		return true
	}
	return false
}

func isAccountUser(c *gin.Context) bool {
	return !isAdminCaller(c)
}

func requireAdmin(c *gin.Context) bool {
	if isAdminCaller(c) {
		return true
	}
	response.Forbidden(c, "admin only")
	return false
}

func requireStewardAccount(c *gin.Context, store *service.StewardStore, accountID int64) bool {
	if isAdminCaller(c) {
		return true
	}
	subject, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || subject.UserID <= 0 || store == nil || !store.OwnsAccount(c.Request.Context(), accountID, subject.UserID) {
		response.Forbidden(c, "not your account")
		return false
	}
	return true
}

func requireStewardAccounts(c *gin.Context, store *service.StewardStore, accountIDs []int64) bool {
	if isAdminCaller(c) {
		return true
	}
	subject, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || subject.UserID <= 0 || store == nil {
		response.Forbidden(c, "forbidden")
		return false
	}
	for _, id := range accountIDs {
		if !store.OwnsAccount(c.Request.Context(), id, subject.UserID) {
			response.Forbidden(c, "not your account")
			return false
		}
	}
	return true
}

func requireStewardProxy(c *gin.Context, store *service.StewardStore, proxyID int64) bool {
	if isAdminCaller(c) {
		return true
	}
	subject, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || subject.UserID <= 0 || store == nil || !store.OwnsProxy(c.Request.Context(), proxyID, subject.UserID) {
		response.Forbidden(c, "not your proxy")
		return false
	}
	return true
}

func requireStewardProxies(c *gin.Context, store *service.StewardStore, proxyIDs []int64) bool {
	if isAdminCaller(c) {
		return true
	}
	subject, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || subject.UserID <= 0 || store == nil {
		response.Forbidden(c, "forbidden")
		return false
	}
	for _, id := range proxyIDs {
		if !store.OwnsProxy(c.Request.Context(), id, subject.UserID) {
			response.Forbidden(c, "not your proxy")
			return false
		}
	}
	return true
}

func privateAccountOwner(c *gin.Context) int64 {
	if !isAccountUser(c) {
		return 0
	}
	if subject, ok := middleware.GetAuthSubjectFromContext(c); ok && subject.UserID > 0 {
		return subject.UserID
	}
	return 0
}

func allowAccountProxyRequired(c *gin.Context, store *service.StewardStore, proxyID *int64, requireNonEmpty bool) bool {
	if proxyID == nil || *proxyID == 0 {
		if requireNonEmpty {
			response.ErrorFrom(c, service.ErrProxyRequired)
			return false
		}
		return true
	}
	if *proxyID < 0 {
		response.BadRequest(c, "Invalid proxy ID")
		return false
	}
	if isAdminCaller(c) {
		if store != nil && !store.HasVerifiedProxyExit(c.Request.Context(), *proxyID) {
			response.BadRequest(c, "proxy exit IP and timezone must be verified before binding")
			return false
		}
		return true
	}
	subject, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || subject.UserID <= 0 || store == nil || !store.CanUseProxy(c.Request.Context(), *proxyID, subject.UserID) {
		response.Forbidden(c, "not your proxy or proxy exit not verified")
		return false
	}
	return true
}

func allowAccountProxy(c *gin.Context, store *service.StewardStore, proxyID *int64) bool {
	return allowAccountProxyRequired(c, store, proxyID, isAccountUser(c))
}

// allowOwnedBackupProxy verifies a backup proxy binding. Non-admin callers may
// only select a verified proxy they directly own (never a rented proxy clone).
func allowOwnedBackupProxy(c *gin.Context, store *service.StewardStore, backupProxyID *int64) bool {
	if backupProxyID == nil || *backupProxyID == 0 {
		return true
	}
	if *backupProxyID < 0 {
		response.BadRequest(c, "Invalid proxy ID")
		return false
	}
	if isAdminCaller(c) {
		if store != nil && !store.HasVerifiedProxyExit(c.Request.Context(), *backupProxyID) {
			response.BadRequest(c, "proxy exit IP and timezone must be verified before binding")
			return false
		}
		return true
	}
	subject, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || subject.UserID <= 0 || store == nil {
		response.Forbidden(c, "not your proxy")
		return false
	}
	if !store.HasVerifiedProxyExit(c.Request.Context(), *backupProxyID) || !store.OwnsProxy(c.Request.Context(), *backupProxyID, subject.UserID) {
		response.Forbidden(c, "backup proxy must be an owned verified proxy")
		return false
	}
	return true
}

func stripAdminExtraKeys(extra map[string]any) {
	if extra == nil {
		return
	}
	for k := range extra {
		if strings.HasPrefix(k, "upstream_billing_") {
			delete(extra, k)
		}
	}
	for _, k := range []string{
		"window_cost_limit",
		"window_cost_sticky_reserve",
		"max_sessions",
		"session_idle_timeout_minutes",
		"base_rpm",
		"rpm_strategy",
		"rpm_sticky_buffer",
		"user_msg_queue_mode",
		"quota_limit",
		"quota_daily_limit",
		"quota_weekly_limit",
	} {
		delete(extra, k)
	}
}

func accountCreatePolicy(c *gin.Context, input *service.CreateAccountInput) *service.CreateAccountInput {
	if input == nil {
		return nil
	}
	nonAdmin := !isAdminCaller(c)
	personalScope := nonAdmin || isPersonalAccountScope(c)
	if personalScope {
		if nonAdmin {
			if subject, ok := middleware.GetAuthSubjectFromContext(c); ok && subject.UserID > 0 {
				input.PrivateOwnerUserID = subject.UserID
			}
		}
		input.GroupIDs = nil
		input.Priority = 0
		input.RateMultiplier = nil
		input.LoadFactor = nil
		input.ProbeEnabled = nil
		input.GroupSyncEnabled = nil
		input.SkipDefaultGroupBind = true
		stripAdminExtraKeys(input.Extra)
	}
	return input
}

func accountUpdatePolicy(c *gin.Context, input *service.UpdateAccountInput) *service.UpdateAccountInput {
	if input == nil {
		return nil
	}
	if !isAdminCaller(c) || isPersonalAccountScope(c) {
		input.GroupIDs = nil
		input.Priority = nil
		input.RateMultiplier = nil
		input.LoadFactor = nil
		input.ProbeEnabled = nil
		input.GroupSyncEnabled = nil
		input.RateSyncEnabled = nil
		stripAdminExtraKeys(input.Extra)
	}
	return input
}

// filterAndSortOwnedAccounts applies the exact same filter and sort semantics as
// accountRepository.ListWithFilters to steward-scoped account slices (used by
// personal mode /accounts and admin owner_user_id filtering).
func filterAndSortOwnedAccounts(
	fetched []*service.Account,
	platform, accountType, status, search string,
	groupID int64,
	privacyMode, sortBy, sortOrder string,
	now time.Time,
) []service.Account {
	owned := make([]service.Account, 0, len(fetched))
	searchLower := strings.ToLower(strings.TrimSpace(search))
	privacyMode = strings.TrimSpace(privacyMode)

	for _, acc := range fetched {
		if acc == nil {
			continue
		}
		if platform != "" && acc.Platform != platform {
			continue
		}
		if accountType != "" && acc.Type != accountType {
			continue
		}
		if status != "" && !accountMatchesStatusFilter(acc, status, now) {
			continue
		}
		if searchLower != "" && !strings.Contains(strings.ToLower(acc.Name), searchLower) {
			continue
		}
		if groupID != 0 && !accountMatchesGroupFilter(acc, groupID) {
			continue
		}
		if privacyMode != "" && !accountMatchesPrivacyModeFilter(acc, privacyMode) {
			continue
		}
		owned = append(owned, *acc)
	}

	sortOwnedAccounts(owned, sortBy, sortOrder, now)
	return owned
}

func accountMatchesStatusFilter(acc *service.Account, status string, now time.Time) bool {
	isRateLimited := acc.RateLimitResetAt != nil && acc.RateLimitResetAt.After(now)
	isTempUnsched := acc.TempUnschedulableUntil != nil && acc.TempUnschedulableUntil.After(now)
	switch status {
	case service.StatusActive:
		return acc.Status == service.StatusActive && acc.Schedulable && !isRateLimited && !isTempUnsched
	case "rate_limited":
		return acc.Status == service.StatusActive && isRateLimited && !isTempUnsched
	case "temp_unschedulable":
		return acc.Status == service.StatusActive && isTempUnsched
	case "unschedulable":
		return acc.Status == service.StatusActive && !acc.Schedulable && !isRateLimited && !isTempUnsched
	default:
		return acc.Status == status
	}
}

func accountMatchesGroupFilter(acc *service.Account, groupID int64) bool {
	if groupID == service.AccountListGroupUngrouped {
		return len(acc.GroupIDs) == 0 && len(acc.AccountGroups) == 0
	}
	if groupID > 0 {
		for _, gid := range acc.GroupIDs {
			if gid == groupID {
				return true
			}
		}
		for _, ag := range acc.AccountGroups {
			if ag.GroupID == groupID {
				return true
			}
		}
		return false
	}
	return true
}

func accountMatchesPrivacyModeFilter(acc *service.Account, privacyMode string) bool {
	pm := ""
	if acc.Extra != nil {
		if v, ok := acc.Extra["privacy_mode"].(string); ok {
			pm = v
		}
	}
	if privacyMode == service.AccountPrivacyModeUnsetFilter {
		return strings.TrimSpace(pm) == ""
	}
	return pm == privacyMode
}

func sortOwnedAccounts(owned []service.Account, sortBy, sortOrder string, now time.Time) {
	key := strings.ToLower(strings.TrimSpace(sortBy))
	desc := strings.EqualFold(strings.TrimSpace(sortOrder), "desc")

	compareID := func(a, b int64) bool {
		if desc {
			return a > b
		}
		return a < b
	}
	compareNullableTime := func(a, b *time.Time, aID, bID int64) bool {
		if a == nil && b == nil {
			return compareID(aID, bID)
		}
		if a == nil {
			return false
		}
		if b == nil {
			return true
		}
		if a.Equal(*b) {
			return compareID(aID, bID)
		}
		if desc {
			return a.After(*b)
		}
		return a.Before(*b)
	}

	sort.SliceStable(owned, func(i, j int) bool {
		a, b := owned[i], owned[j]
		switch key {
		case "", "name":
			an, bn := strings.ToLower(a.Name), strings.ToLower(b.Name)
			if an == bn {
				if a.Name == b.Name {
					return compareID(a.ID, b.ID)
				}
				if desc {
					return a.Name > b.Name
				}
				return a.Name < b.Name
			}
			if desc {
				return an > bn
			}
			return an < bn
		case "id":
			return compareID(a.ID, b.ID)
		case "status":
			if a.Status == b.Status {
				return compareID(a.ID, b.ID)
			}
			if desc {
				return a.Status > b.Status
			}
			return a.Status < b.Status
		case "schedulable":
			if a.Schedulable == b.Schedulable {
				return compareID(a.ID, b.ID)
			}
			if desc {
				return a.Schedulable && !b.Schedulable
			}
			return !a.Schedulable && b.Schedulable
		case "priority":
			if a.Priority == b.Priority {
				return compareID(a.ID, b.ID)
			}
			if desc {
				return a.Priority > b.Priority
			}
			return a.Priority < b.Priority
		case "rate_multiplier":
			ar, br := a.BillingRateMultiplier(), b.BillingRateMultiplier()
			if ar == br {
				return compareID(a.ID, b.ID)
			}
			if desc {
				return ar > br
			}
			return ar < br
		case "last_used_at":
			return compareNullableTime(a.LastUsedAt, b.LastUsedAt, a.ID, b.ID)
		case "expires_at":
			return compareNullableTime(a.ExpiresAt, b.ExpiresAt, a.ID, b.ID)
		case "created_at":
			if a.CreatedAt.Equal(b.CreatedAt) {
				return compareID(a.ID, b.ID)
			}
			if desc {
				return a.CreatedAt.After(b.CreatedAt)
			}
			return a.CreatedAt.Before(b.CreatedAt)
		case "upstream_billing_rate":
			ar, aOK := effectiveUpstreamBillingSortRate(a.Extra, now)
			br, bOK := effectiveUpstreamBillingSortRate(b.Extra, now)
			if !aOK && !bOK {
				return compareID(a.ID, b.ID)
			}
			if !aOK {
				return false // NULLS LAST
			}
			if !bOK {
				return true // NULLS LAST
			}
			if ar == br {
				return compareID(a.ID, b.ID)
			}
			if desc {
				return ar > br
			}
			return ar < br
		default:
			an, bn := strings.ToLower(a.Name), strings.ToLower(b.Name)
			if an == bn {
				return compareID(a.ID, b.ID)
			}
			if desc {
				return an > bn
			}
			return an < bn
		}
	})
}

func extractFiniteExtraNumber(raw any) (float64, bool) {
	switch v := raw.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func parseClockMinutes(clock string) (int, bool) {
	if len(clock) != 5 || clock[2] != ':' {
		return 0, false
	}
	hh, err1 := strconv.Atoi(clock[:2])
	mm, err2 := strconv.Atoi(clock[3:])
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

func effectiveUpstreamBillingSortRate(extra map[string]any, now time.Time) (float64, bool) {
	if extra == nil {
		return 0, false
	}
	rawProbe, ok := extra[service.UpstreamBillingProbeExtraKey]
	if !ok || rawProbe == nil {
		return 0, false
	}
	probeMap, ok := rawProbe.(map[string]any)
	if !ok {
		encoded, err := json.Marshal(rawProbe)
		if err != nil {
			return 0, false
		}
		if err := json.Unmarshal(encoded, &probeMap); err != nil {
			return 0, false
		}
	}
	status, _ := probeMap["status"].(string)
	if status != service.UpstreamBillingProbeStatusOK && status != service.UpstreamBillingProbeStatusFailed {
		return 0, false
	}
	data, ok := probeMap["data"].(map[string]any)
	if !ok || data == nil {
		return 0, false
	}
	resolved, hasResolved := extractFiniteExtraNumber(data["resolved_rate_multiplier"])
	peakEnabled, hasPeakEnabled := data["peak_rate_enabled"].(bool)
	effective, hasEffective := extractFiniteExtraNumber(data["effective_rate_multiplier"])

	if hasResolved && hasPeakEnabled {
		if scope, _ := data["billing_scope"].(string); scope != "token" {
			return 0, false
		}
		if !peakEnabled {
			return resolved, true
		}
		startStr, _ := data["peak_start"].(string)
		endStr, _ := data["peak_end"].(string)
		tzName, _ := data["timezone"].(string)
		peakMult, hasPeakMult := extractFiniteExtraNumber(data["peak_rate_multiplier"])
		startMin, okStart := parseClockMinutes(startStr)
		endMin, okEnd := parseClockMinutes(endStr)
		if !okStart || !okEnd || startMin >= endMin || !hasPeakMult || peakMult < 0 || strings.TrimSpace(tzName) == "" {
			return 0, false
		}
		loc, err := time.LoadLocation(tzName)
		if err != nil {
			return 0, false
		}
		local := now.In(loc)
		localMin := local.Hour()*60 + local.Minute()
		if localMin >= startMin && localMin < endMin {
			return resolved * peakMult, true
		}
		return resolved, true
	}
	if !hasResolved && !hasPeakEnabled && hasEffective {
		return effective, true
	}
	return 0, false
}

func rejectInvalidOptionalConcurrency(c *gin.Context, concurrency *int) bool {
	if concurrency == nil {
		return true
	}
	if err := service.ValidateAccountConcurrency(*concurrency); err != nil {
		response.ErrorFrom(c, err)
		return false
	}
	return true
}

func requireValidNonAdminSubject(c *gin.Context, store *service.StewardStore) (int64, bool) {
	subject, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || subject.UserID <= 0 || store == nil {
		response.Forbidden(c, "forbidden")
		return 0, false
	}
	return subject.UserID, true
}

var _ = infraerrors.BadRequest

type accountImportCaller struct {
	userID     int64
	restricted bool
}

func (h *AntigravityOAuthHandler) SetStewards(store *service.StewardStore) { h.stewards = store }
func (h *GeminiOAuthHandler) SetStewards(store *service.StewardStore)      { h.stewards = store }
func (h *OAuthHandler) SetStewards(store *service.StewardStore)            { h.stewards = store }
func (h *CNProviderHandler) SetStewards(store *service.StewardStore)       { h.stewards = store }
