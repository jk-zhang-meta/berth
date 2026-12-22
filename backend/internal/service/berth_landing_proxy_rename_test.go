//go:build unit

package service

import (
	"context"
	"database/sql"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/stretchr/testify/require"
)

func TestAdminProxyUpdate_EdgeLandingRenamePreservesVirtualTransport(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	mock.ExpectQuery(`SELECT COALESCE\(source_type, ''\), edge_node_id`).
		WithArgs(int64(56)).
		WillReturnRows(sqlmock.NewRows([]string{"source_type", "edge_node_id"}).
			AddRow(ProxySourceTypeEdgeLandingGrant, int64(9)))
	mock.ExpectQuery(`SELECT id, node_id\s+FROM berth_landing_node_grants`).
		WithArgs(int64(56)).
		WillReturnRows(sqlmock.NewRows([]string{"id", "node_id"}).AddRow(int64(701), int64(9)))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT id FROM berth_edge_nodes WHERE id = \$1 FOR UPDATE`).WithArgs(int64(9)).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(9)))
	mock.ExpectQuery(`SELECT status, expires_at, max_accounts, max_rpm, max_concurrency\s+FROM berth_landing_node_grants`).
		WithArgs(int64(701)).
		WillReturnRows(sqlmock.NewRows([]string{"status", "expires_at", "max_accounts", "max_rpm", "max_concurrency"}).
			AddRow(GrantStatusActive, nil, 1, 0, 0))
	mock.ExpectQuery(`SELECT status\s+FROM proxies\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR UPDATE`).
		WithArgs(int64(56)).
		WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow(StatusActive))
	mock.ExpectExec(`UPDATE berth_landing_node_grants\s+SET expires_at = \$2`).
		WithArgs(int64(701), sql.NullTime{}, 1, 0, 0).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE proxies\s+SET name = \$2`).
		WithArgs(int64(56), "Houston (母机 7600X)", sql.NullTime{}, 0, 1, 0, 0).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	repo := &updatingProxyRepoStub{
		proxyRepoStub: &proxyRepoStub{},
		proxy: &Proxy{
			ID:           56,
			Name:         "edge-landing-houston(host)-u1",
			Protocol:     "https",
			Host:         "houston(host).edge.internal",
			Port:         443,
			Status:       StatusActive,
			FallbackMode: FallbackModeNone,
		},
	}
	prober := &recordingProxyExitProber{}
	svc := &adminServiceImpl{
		proxyRepo:   repo,
		proxyProber: prober,
		marketplace: &MarketplaceService{db: db},
	}

	tamperedUser, tamperedPass := "evil", "secret"
	got, err := svc.UpdateProxy(context.Background(), 56, &UpdateProxyInput{
		Name:     "Houston (母机 7600X)",
		Protocol: "socks5",
		Host:     "tampered.example.com",
		Port:     1080,
		Username: &tamperedUser,
		Password: &tamperedPass,
	})
	require.NoError(t, err)
	require.Equal(t, "Houston (母机 7600X)", got.Name)
	require.Equal(t, "https", got.Protocol)
	require.Equal(t, "node-9.edge.internal", got.Host)
	require.Equal(t, 443, got.Port)
	require.Empty(t, got.Username)
	require.Empty(t, got.Password)
	require.Equal(t, 0, repo.updateCalls, "managed landing proxy update runs in a single SQL transaction")
	require.Empty(t, prober.url, "managed landing proxy rename must not fail on external proxy probe")
	require.NoError(t, mock.ExpectationsWereMet())
}
