//go:build unit

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

type berthProxyScopeAdminStub struct {
	service.AdminService
	allProxies             map[int64]service.Proxy
	listAll                []service.ProxyWithAccountCount
	accountsByProxy        map[int64][]service.ProxyAccountSummary
	getProxyAccountsCalled int
	createdAccount         *service.Account
	groups                 []service.Group
}

func (s *berthProxyScopeAdminStub) ListProxiesWithAccountCount(_ context.Context, _, _ int, _, _, _, _, _ string) ([]service.ProxyWithAccountCount, int64, error) {
	return s.listAll, int64(len(s.listAll)), nil
}

func (s *berthProxyScopeAdminStub) GetAllProxies(_ context.Context) ([]service.Proxy, error) {
	out := make([]service.Proxy, 0, len(s.listAll))
	for _, p := range s.listAll {
		out = append(out, p.Proxy)
	}
	return out, nil
}

func (s *berthProxyScopeAdminStub) GetAllProxiesWithAccountCount(_ context.Context) ([]service.ProxyWithAccountCount, error) {
	return s.listAll, nil
}

func (s *berthProxyScopeAdminStub) GetProxiesByIDs(_ context.Context, ids []int64) ([]service.Proxy, error) {
	out := make([]service.Proxy, 0, len(ids))
	for _, id := range ids {
		if p, ok := s.allProxies[id]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *berthProxyScopeAdminStub) GetProxyAccounts(_ context.Context, proxyID int64) ([]service.ProxyAccountSummary, error) {
	s.getProxyAccountsCalled++
	return s.accountsByProxy[proxyID], nil
}

func (s *berthProxyScopeAdminStub) CreateAccount(_ context.Context, in *service.CreateAccountInput) (*service.Account, error) {
	acc := &service.Account{
		ID:       321,
		Name:     in.Name,
		Platform: in.Platform,
		Type:     in.Type,
		Status:   service.StatusActive,
	}
	s.createdAccount = acc
	return acc, nil
}

func (s *berthProxyScopeAdminStub) ForceAntigravityPrivacy(_ context.Context, _ *service.Account) string {
	return ""
}

func (s *berthProxyScopeAdminStub) ForceOpenAIPrivacy(_ context.Context, _ *service.Account) string {
	return ""
}

func (s *berthProxyScopeAdminStub) GetAllGroups(_ context.Context) ([]service.Group, error) {
	return s.groups, nil
}

func (s *berthProxyScopeAdminStub) ListGroups(_ context.Context, _, _ int, _, _, _ string, _ *bool, _, _ string) ([]service.Group, int64, error) {
	return s.groups, int64(len(s.groups)), nil
}

func newProxyScopeTestFixture() *berthProxyScopeAdminStub {
	now := time.Now().UTC()
	u1Owned := service.Proxy{
		ID: 10, Name: "u1-direct-proxy", Protocol: "socks5", Host: "10.0.0.10", Port: 1080,
		Username: "u1", Password: "secret-owned-password", Status: "active", CreatedAt: now,
	}
	u1Grant := service.Proxy{
		ID: 11, Name: "edge-landing-Houston(Host)-u1", Protocol: "https", Host: "node-1.edge.internal", Port: 443,
		Status: "active", ExitIP: "198.51.100.1", ExitCountryCode: "US", ExitTimezone: "America/Chicago", CreatedAt: now,
	}
	u1Rental := service.Proxy{
		ID: 12, Name: "Tokyo Rental u1", Protocol: "socks5", Host: "rent.secret.host", Port: 2080,
		Username: "rent-u", Password: "rent-secret-password", Status: "active", ExitCountryCode: "JP", CreatedAt: now,
	}
	u25Grant := service.Proxy{
		ID: 25, Name: "edge-landing-Houston(Host)-u25", Protocol: "https", Host: "node-1.edge.internal", Port: 443,
		Status: "active", ExitIP: "198.51.100.25", ExitCountryCode: "US", ExitTimezone: "America/Chicago", CreatedAt: now,
	}
	return &berthProxyScopeAdminStub{
		allProxies: map[int64]service.Proxy{
			10: u1Owned,
			11: u1Grant,
			12: u1Rental,
			25: u25Grant,
		},
		listAll: []service.ProxyWithAccountCount{
			{Proxy: u1Owned, AccountCount: 1},
			{Proxy: u1Grant, AccountCount: 2},
			{Proxy: u1Rental, AccountCount: 0},
			{Proxy: u25Grant, AccountCount: 3},
		},
		accountsByProxy: map[int64][]service.ProxyAccountSummary{
			10: {{ID: 101, Name: "a1"}},
			11: {{ID: 102, Name: "a2"}, {ID: 103, Name: "a3"}},
			25: {{ID: 201, Name: "b1"}},
		},
	}
}

func TestProxyHandlerListAndGetAllOwnerScope(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	stewards := service.NewStewardStore(db)
	stub := newProxyScopeTestFixture()
	h := NewProxyHandler(stub)
	h.SetStewards(stewards)

	t.Run("admin list with owner_user_id=1 unions owned+grant+rental and excludes u25 without N+1 GetProxyAccounts", func(t *testing.T) {
		stub.getProxyAccountsCalled = 0
		mock.ExpectQuery(`SELECT proxy_id FROM proxy_stewards`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id"}).AddRow(int64(10)))
		mock.ExpectQuery(`FROM berth_marketplace_orders`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "expires_at"}).AddRow(int64(12), int64(501), nil))
		mock.ExpectQuery(`FROM berth_landing_node_grants`).WithArgs(int64(1), service.ProxySourceTypeEdgeLandingGrant).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "expires_at"}).AddRow(int64(11), int64(701), nil))
		// Batched account count query (eliminates N+1 GetProxyAccounts).
		mock.ExpectQuery(`SELECT proxy_id, COUNT\(\*\)\s+FROM accounts`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "count"}).
				AddRow(int64(10), int64(1)).
				AddRow(int64(11), int64(2)))
		// Batched source_type metadata query.
		mock.ExpectQuery(`SELECT p\.id,\s+COALESCE\(p\.source_type`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "source_type", "order_id"}).
				AddRow(int64(10), service.ProxySourceTypeExternal, int64(0)).
				AddRow(int64(11), service.ProxySourceTypeEdgeLandingGrant, int64(0)).
				AddRow(int64(12), service.ProxySourceTypeMarketplaceRental, int64(501)))
		// LabelsForProxies resolves proxy_stewards, then remaining from grants, then remaining from orders.
		mock.ExpectQuery(`FROM proxy_stewards s JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}).AddRow(int64(10), int64(1), "admin@berth.local"))
		mock.ExpectQuery(`FROM berth_landing_node_grants g JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}).AddRow(int64(11), int64(1), "admin@berth.local"))
		mock.ExpectQuery(`FROM berth_marketplace_orders o JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "label"}).AddRow(int64(12), int64(1), "admin@berth.local"))

		rec := runAdminRouteTest(http.MethodGet, "/proxies?owner_user_id=1", "", service.RoleAdmin, 1, nil, h.List)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Zero(t, stub.getProxyAccountsCalled, "List must use batched account counts instead of N+1 GetProxyAccounts")

		var resp struct {
			Data struct {
				Items []map[string]any `json:"items"`
				Total int64            `json:"total"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Equal(t, int64(3), resp.Data.Total)
		gotIDs := make([]int64, 0, len(resp.Data.Items))
		byID := map[int64]map[string]any{}
		for _, item := range resp.Data.Items {
			id := int64(item["id"].(float64))
			gotIDs = append(gotIDs, id)
			byID[id] = item
		}
		require.ElementsMatch(t, []int64{10, 11, 12}, gotIDs)
		require.NotContains(t, gotIDs, int64(25))
		require.Equal(t, true, byID[11]["is_edge_landing"])
		require.Equal(t, float64(2), byID[11]["account_count"])
		require.Equal(t, float64(1), byID[11]["owner_user_id"])
		require.Equal(t, "admin@berth.local", byID[11]["owner_label"])
		require.Equal(t, true, byID[12]["is_rental"])
		require.Equal(t, float64(501), byID[12]["rental_order_id"])
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("admin getAll with owner_user_id=1 returns ONLY u1 scoped proxies and excludes u25", func(t *testing.T) {
		stub.getProxyAccountsCalled = 0
		mock.ExpectQuery(`SELECT proxy_id FROM proxy_stewards`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id"}).AddRow(int64(10)))
		mock.ExpectQuery(`FROM berth_marketplace_orders`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "expires_at"}).AddRow(int64(12), int64(501), nil))
		mock.ExpectQuery(`FROM berth_landing_node_grants`).WithArgs(int64(1), service.ProxySourceTypeEdgeLandingGrant).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "expires_at"}).AddRow(int64(11), int64(701), nil))
		mock.ExpectQuery(`SELECT proxy_id, COUNT\(\*\)\s+FROM accounts`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "count"}).
				AddRow(int64(10), int64(1)).
				AddRow(int64(11), int64(2)))
		mock.ExpectQuery(`SELECT p\.id,\s+COALESCE\(p\.source_type`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "source_type", "order_id"}).
				AddRow(int64(10), service.ProxySourceTypeExternal, int64(0)).
				AddRow(int64(11), service.ProxySourceTypeEdgeLandingGrant, int64(0)).
				AddRow(int64(12), service.ProxySourceTypeMarketplaceRental, int64(501)))

		rec := runAdminRouteTest(http.MethodGet, "/proxies/all?owner_user_id=1&with_count=true", "", service.RoleAdmin, 1, nil, h.GetAll)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Zero(t, stub.getProxyAccountsCalled, "GetAll must use batched account counts instead of N+1 GetProxyAccounts")
		require.NotContains(t, rec.Body.String(), "edge-landing-Houston(Host)-u25")
		require.NotContains(t, rec.Body.String(), "secret-owned-password")
		require.NotContains(t, rec.Body.String(), "rent-secret-password")

		var resp struct {
			Data []map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Len(t, resp.Data, 3)
		byID := map[int64]map[string]any{}
		for _, item := range resp.Data {
			byID[int64(item["id"].(float64))] = item
		}
		require.Contains(t, byID, int64(10))
		require.Contains(t, byID, int64(11))
		require.Contains(t, byID, int64(12))
		require.NotContains(t, byID, int64(25))
		require.Equal(t, float64(2), byID[11]["account_count"])
		require.Equal(t, true, byID[11]["is_edge_landing"])
		require.Equal(t, "", byID[11]["host"])
		require.Equal(t, true, byID[12]["is_rental"])
		require.Equal(t, float64(501), byID[12]["rental_order_id"])
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("admin list and getAll without owner_user_id return all platform proxies with source metadata and owner labels", func(t *testing.T) {
		mock.ExpectQuery(`SELECT p\.id,\s+COALESCE\(p\.source_type`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "source_type", "order_id"}).
				AddRow(int64(10), service.ProxySourceTypeExternal, int64(0)).
				AddRow(int64(11), service.ProxySourceTypeEdgeLandingGrant, int64(0)).
				AddRow(int64(12), service.ProxySourceTypeMarketplaceRental, int64(501)).
				AddRow(int64(25), service.ProxySourceTypeEdgeLandingGrant, int64(0)))
		mock.ExpectQuery(`FROM proxy_stewards s JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}).AddRow(int64(10), int64(1), "admin@berth.local"))
		mock.ExpectQuery(`FROM berth_landing_node_grants g JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}).
				AddRow(int64(11), int64(1), "admin@berth.local").
				AddRow(int64(25), int64(25), "user25@berth.local"))
		mock.ExpectQuery(`FROM berth_marketplace_orders o JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "label"}).AddRow(int64(12), int64(1), "admin@berth.local"))

		rec := runAdminRouteTest(http.MethodGet, "/proxies", "", service.RoleAdmin, 1, nil, h.List)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		var listResp struct {
			Data struct {
				Items []map[string]any `json:"items"`
				Total int64            `json:"total"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listResp))
		require.Equal(t, int64(4), listResp.Data.Total)
		byID := map[int64]map[string]any{}
		for _, item := range listResp.Data.Items {
			byID[int64(item["id"].(float64))] = item
		}
		require.Equal(t, float64(1), byID[11]["owner_user_id"])
		require.Equal(t, "admin@berth.local", byID[11]["owner_label"])
		require.Equal(t, true, byID[11]["is_edge_landing"])
		require.Equal(t, true, byID[12]["is_rental"], "Platform Ops view must populate is_rental from source_type")
		require.Equal(t, float64(501), byID[12]["rental_order_id"])
		require.Equal(t, "JP", byID[12]["country_code"])
		require.Equal(t, float64(25), byID[25]["owner_user_id"])
		require.Equal(t, "user25@berth.local", byID[25]["owner_label"])
		require.NoError(t, mock.ExpectationsWereMet())

		mock.ExpectQuery(`SELECT p\.id,\s+COALESCE\(p\.source_type`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "source_type", "order_id"}).
				AddRow(int64(10), service.ProxySourceTypeExternal, int64(0)).
				AddRow(int64(11), service.ProxySourceTypeEdgeLandingGrant, int64(0)).
				AddRow(int64(12), service.ProxySourceTypeMarketplaceRental, int64(501)).
				AddRow(int64(25), service.ProxySourceTypeEdgeLandingGrant, int64(0)))
		recAll := runAdminRouteTest(http.MethodGet, "/proxies/all", "", service.RoleAdmin, 1, nil, h.GetAll)
		require.Equal(t, http.StatusOK, recAll.Code, recAll.Body.String())
		var allResp struct {
			Data []map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(recAll.Body.Bytes(), &allResp))
		require.Len(t, allResp.Data, 4)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("non-admin search does NOT match redacted rental or landing proxy host (closes host oracle)", func(t *testing.T) {
		// User 1 (as non-admin) has owned proxy #10 (10.0.0.10), grant #11 (node-1.edge.internal), rental #12 (rent.secret.host).
		// Searching for "rent.secret" MUST return 0 rows!
		mock.ExpectQuery(`SELECT proxy_id FROM proxy_stewards`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id"}).AddRow(int64(10)))
		mock.ExpectQuery(`FROM berth_marketplace_orders`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "expires_at"}).AddRow(int64(12), int64(501), nil))
		mock.ExpectQuery(`FROM berth_landing_node_grants`).WithArgs(int64(1), service.ProxySourceTypeEdgeLandingGrant).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "expires_at"}).AddRow(int64(11), int64(701), nil))

		recSecret := runAdminRouteTest(http.MethodGet, "/proxies?search=rent.secret", "", service.RoleUser, 1, nil, h.List)
		require.Equal(t, http.StatusOK, recSecret.Code, recSecret.Body.String())
		var secretResp struct {
			Data struct {
				Items []map[string]any `json:"items"`
				Total int64            `json:"total"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(recSecret.Body.Bytes(), &secretResp))
		require.Equal(t, int64(0), secretResp.Data.Total, "search must NOT match redacted rental host")
		require.NoError(t, mock.ExpectationsWereMet())

		// Searching by rental proxy's visible Name ("Tokyo") STILL matches!
		mock.ExpectQuery(`SELECT proxy_id FROM proxy_stewards`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id"}).AddRow(int64(10)))
		mock.ExpectQuery(`FROM berth_marketplace_orders`).WithArgs(int64(1)).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "expires_at"}).AddRow(int64(12), int64(501), nil))
		mock.ExpectQuery(`FROM berth_landing_node_grants`).WithArgs(int64(1), service.ProxySourceTypeEdgeLandingGrant).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "expires_at"}).AddRow(int64(11), int64(701), nil))
		mock.ExpectQuery(`SELECT proxy_id, COUNT\(\*\)\s+FROM accounts`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "count"}))
		mock.ExpectQuery(`SELECT p\.id,\s+COALESCE\(p\.source_type`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "source_type", "order_id"}).
				AddRow(int64(12), service.ProxySourceTypeMarketplaceRental, int64(501)))
		mock.ExpectQuery(`FROM proxy_stewards s JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}))
		mock.ExpectQuery(`FROM berth_landing_node_grants g JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}))
		mock.ExpectQuery(`FROM berth_marketplace_orders o JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "label"}).AddRow(int64(12), int64(1), "u1@berth.local"))

		recName := runAdminRouteTest(http.MethodGet, "/proxies?search=Tokyo", "", service.RoleUser, 1, nil, h.List)
		require.Equal(t, http.StatusOK, recName.Code, recName.Body.String())
		var nameResp struct {
			Data struct {
				Items []map[string]any `json:"items"`
				Total int64            `json:"total"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(recName.Body.Bytes(), &nameResp))
		require.Equal(t, int64(1), nameResp.Data.Total)
		require.Equal(t, "", nameResp.Data.Items[0]["host"])
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("non-admin passing owner_user_id=1 stays forcibly locked to own uid=25 on List and GetAll", func(t *testing.T) {
		// List: must query with uid=25, never 1.
		mock.ExpectQuery(`SELECT proxy_id FROM proxy_stewards`).WithArgs(int64(25)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id"}))
		mock.ExpectQuery(`FROM berth_marketplace_orders`).WithArgs(int64(25)).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "expires_at"}))
		mock.ExpectQuery(`FROM berth_landing_node_grants`).WithArgs(int64(25), service.ProxySourceTypeEdgeLandingGrant).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "expires_at"}).AddRow(int64(25), int64(725), nil))
		mock.ExpectQuery(`SELECT proxy_id, COUNT\(\*\)\s+FROM accounts`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "count"}).AddRow(int64(25), int64(1)))
		mock.ExpectQuery(`SELECT p\.id,\s+COALESCE\(p\.source_type`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "source_type", "order_id"}).AddRow(int64(25), service.ProxySourceTypeEdgeLandingGrant, int64(0)))
		mock.ExpectQuery(`FROM proxy_stewards s JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}))
		mock.ExpectQuery(`FROM berth_landing_node_grants g JOIN users u`).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "label"}).AddRow(int64(25), int64(25), "user25@berth.local"))

		recList := runAdminRouteTest(http.MethodGet, "/proxies?owner_user_id=1", "", service.RoleUser, 25, nil, h.List)
		require.Equal(t, http.StatusOK, recList.Code, recList.Body.String())
		require.Contains(t, recList.Body.String(), "edge-landing-Houston(Host)-u25")
		require.NotContains(t, recList.Body.String(), "edge-landing-Houston(Host)-u1")
		require.NotContains(t, recList.Body.String(), "198.51.100.25") // redacted IPAddress for non-admin grant
		require.NoError(t, mock.ExpectationsWereMet())

		// GetAll: must query with uid=25, never 1.
		mock.ExpectQuery(`SELECT proxy_id FROM proxy_stewards`).WithArgs(int64(25)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id"}))
		mock.ExpectQuery(`FROM berth_marketplace_orders`).WithArgs(int64(25)).
			WillReturnRows(sqlmock.NewRows([]string{"rental_proxy_id", "id", "expires_at"}))
		mock.ExpectQuery(`FROM berth_landing_node_grants`).WithArgs(int64(25), service.ProxySourceTypeEdgeLandingGrant).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "expires_at"}).AddRow(int64(25), int64(725), nil))
		mock.ExpectQuery(`SELECT p\.id,\s+COALESCE\(p\.source_type`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "source_type", "order_id"}).AddRow(int64(25), service.ProxySourceTypeEdgeLandingGrant, int64(0)))

		recAll := runAdminRouteTest(http.MethodGet, "/proxies/all?owner_user_id=1", "", service.RoleUser, 25, nil, h.GetAll)
		require.Equal(t, http.StatusOK, recAll.Code, recAll.Body.String())
		require.Contains(t, recAll.Body.String(), "edge-landing-Houston(Host)-u25")
		require.NotContains(t, recAll.Body.String(), "edge-landing-Houston(Host)-u1")
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestAccountHandlerCreateAdminClaimsStewardOwner(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	stewards := service.NewStewardStore(db)
	stub := newProxyScopeTestFixture()
	h := &AccountHandler{
		adminService: stub,
		stewards:     stewards,
	}

	mock.ExpectQuery(`SELECT EXISTS`).WithArgs(int64(11)).
		WillReturnRows(sqlmock.NewRows([]string{"verified"}).AddRow(true))
	mock.ExpectExec(`INSERT INTO account_stewards`).WithArgs(int64(321), int64(1)).
		WillReturnResult(sqlmock.NewResult(0, 1))

	body := `{"name":"admin-personal-acc","platform":"anthropic","type":"apikey","credentials":{"api_key":"sk-ant-test"},"proxy_id":11,"concurrency":2}`
	rec := runAdminRouteTest(http.MethodPost, "/accounts", body, service.RoleAdmin, 1, nil, h.Create)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotNil(t, stub.createdAccount)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestGroupHandlerAnnotatesPrivateOwnerAccountID(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	stub := newProxyScopeTestFixture()
	stub.groups = []service.Group{
		{ID: 7, Name: "shared-anthropic", Platform: service.PlatformAnthropic, Status: service.StatusActive},
		{ID: 31, Name: "Claude", Platform: service.PlatformAnthropic, Status: service.StatusActive},
	}
	h := NewGroupHandler(stub, nil, nil)
	h.SetStewards(service.NewStewardStore(db))

	t.Run("GetAll populates private_owner_account_id for managed private groups", func(t *testing.T) {
		mock.ExpectQuery(`SELECT group_id, account_id\s+FROM berth_account_groups`).
			WithArgs(int64(7), int64(31)).
			WillReturnRows(sqlmock.NewRows([]string{"group_id", "account_id"}).AddRow(int64(31), int64(26)))

		rec := runAdminRouteTest(http.MethodGet, "/groups/all", "", service.RoleAdmin, 1, nil, h.GetAll)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		var resp struct {
			Data []map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Len(t, resp.Data, 2)
		_, hasOwnerOnShared := resp.Data[0]["private_owner_account_id"]
		require.False(t, hasOwnerOnShared)
		require.Equal(t, float64(26), resp.Data[1]["private_owner_account_id"])
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("List ignores 42P01 when berth_account_groups table does not exist", func(t *testing.T) {
		mock.ExpectQuery(`SELECT group_id, account_id\s+FROM berth_account_groups`).
			WithArgs(int64(7), int64(31)).
			WillReturnError(&pq.Error{Code: "42P01"})

		rec := runAdminRouteTest(http.MethodGet, "/groups", "", service.RoleAdmin, 1, nil, h.List)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "private_owner_account_id")
		require.NoError(t, mock.ExpectationsWereMet())
	})
}
