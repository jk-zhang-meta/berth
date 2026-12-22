//go:build unit

package service

import (
	"context"
	"net/http"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

type preCreateTrackingAccountRepo struct {
	*duplicateAccountRepoStub
	createCalls int
	updateCalls int
	bindCalls   int
}

func (r *preCreateTrackingAccountRepo) Create(ctx context.Context, account *Account) error {
	r.createCalls++
	return r.duplicateAccountRepoStub.Create(ctx, account)
}

func (r *preCreateTrackingAccountRepo) Update(ctx context.Context, account *Account) error {
	r.updateCalls++
	return r.duplicateAccountRepoStub.Update(ctx, account)
}

func (r *preCreateTrackingAccountRepo) BindGroups(ctx context.Context, accountID int64, groupIDs []int64) error {
	r.bindCalls++
	return r.duplicateAccountRepoStub.BindGroups(ctx, accountID, groupIDs)
}

type preCreateGroupRepoStub struct {
	GroupRepository
	byPlatform []Group
	byID       map[int64]*Group
}

func (g *preCreateGroupRepoStub) ListActiveByPlatform(_ context.Context, _ string) ([]Group, error) {
	return g.byPlatform, nil
}

func (g *preCreateGroupRepoStub) GetByID(_ context.Context, id int64) (*Group, error) {
	if grp, ok := g.byID[id]; ok {
		return grp, nil
	}
	return nil, ErrGroupNotFound
}

func TestCreateAccountRejectsForeignPrivateGroupBeforeInsert(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	repo := &preCreateTrackingAccountRepo{duplicateAccountRepoStub: newDuplicateAccountRepoStub()}
	svc := &adminServiceImpl{accountRepo: repo}
	svc.SetMarketplace(NewMarketplaceService(db))

	mock.ExpectQuery(`SELECT EXISTS\(\s*SELECT 1 FROM berth_account_groups\s+WHERE group_id = ANY\(\$1\)\s*\)`).
		WithArgs(pq.Array([]int64{31})).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	acc, err := svc.CreateAccount(context.Background(), &CreateAccountInput{
		Name:                  "must-not-orphan",
		Platform:              PlatformAnthropic,
		Type:                  AccountTypeAPIKey,
		Credentials:           map[string]any{"api_key": "sk-ant-test"},
		Concurrency:           2,
		GroupIDs:              []int64{31},
		SkipMixedChannelCheck: true,
	})
	require.Nil(t, acc)
	require.Error(t, err)
	require.Equal(t, http.StatusForbidden, infraerrors.Code(err))
	require.Equal(t, "PRIVATE_GROUP_FORBIDDEN", infraerrors.Reason(err))
	require.Contains(t, infraerrors.Message(err), "managed private Berth group")
	require.Equal(t, 0, repo.createCalls, "accountRepo.Create must NOT be called when group_ids includes a managed private Berth group")
	require.Equal(t, 0, repo.bindCalls)
	require.Empty(t, repo.accounts)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestCreateAccountSkipsPrivateGroupOnAutoDefaultBinding(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	repo := &preCreateTrackingAccountRepo{duplicateAccountRepoStub: newDuplicateAccountRepoStub()}
	groupRepo := &preCreateGroupRepoStub{
		byPlatform: []Group{
			{ID: 31, Name: "anthropic-default", Platform: PlatformAnthropic, Status: StatusActive},
		},
	}
	svc := &adminServiceImpl{accountRepo: repo, groupRepo: groupRepo}
	svc.SetMarketplace(NewMarketplaceService(db))

	mock.ExpectQuery(`SELECT EXISTS\(\s*SELECT 1 FROM berth_account_groups\s+WHERE group_id = ANY\(\$1\)\s*\)`).
		WithArgs(pq.Array([]int64{31})).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	acc, err := svc.CreateAccount(context.Background(), &CreateAccountInput{
		Name:                  "clean-default-skip",
		Platform:              PlatformAnthropic,
		Type:                  AccountTypeAPIKey,
		Credentials:           map[string]any{"api_key": "sk-ant-test"},
		Concurrency:           2,
		SkipMixedChannelCheck: true,
	})
	require.NoError(t, err)
	require.NotNil(t, acc)
	require.Equal(t, 1, repo.createCalls)
	require.Equal(t, 0, repo.bindCalls, "private group renamed to <platform>-default must be skipped, not bound")
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestUpdateAccountRejectsForeignPrivateGroupBeforeUpdate(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	repo := &preCreateTrackingAccountRepo{duplicateAccountRepoStub: newDuplicateAccountRepoStub()}
	existing := &Account{
		Name:        "existing-acc",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeAPIKey,
		Credentials: map[string]any{"api_key": "sk-ant-old"},
		Concurrency: 2,
		Status:      StatusActive,
		Schedulable: true,
	}
	require.NoError(t, repo.duplicateAccountRepoStub.Create(context.Background(), existing))
	groupRepo := &preCreateGroupRepoStub{
		byID: map[int64]*Group{
			31: {ID: 31, Name: "Claude", Platform: PlatformAnthropic, Status: StatusActive},
		},
	}
	svc := &adminServiceImpl{accountRepo: repo, groupRepo: groupRepo}
	svc.SetMarketplace(NewMarketplaceService(db))

	mock.ExpectQuery(`SELECT EXISTS\(\s*SELECT 1 FROM berth_account_groups\s+WHERE group_id = ANY\(\$1\) AND account_id <> \$2\s*\)`).
		WithArgs(pq.Array([]int64{31}), existing.ID).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

	groupIDs := []int64{31}
	updated, err := svc.UpdateAccount(context.Background(), existing.ID, &UpdateAccountInput{
		Name:                  "renamed-must-not-persist",
		GroupIDs:              &groupIDs,
		SkipMixedChannelCheck: true,
	})
	require.Nil(t, updated)
	require.Error(t, err)
	require.Equal(t, http.StatusForbidden, infraerrors.Code(err))
	require.Equal(t, "PRIVATE_GROUP_FORBIDDEN", infraerrors.Reason(err))
	require.Equal(t, 0, repo.updateCalls, "accountRepo.Update must NOT be called when group_ids includes a foreign private group")
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestCheckManagedProxyDeleteAllowedActionableHTTPMessage(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	market := NewMarketplaceService(db)

	mock.ExpectQuery(`SELECT EXISTS\([\s\S]*berth_landing_node_grants`).WithArgs(int64(77)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	err = market.CheckManagedProxyDeleteAllowed(context.Background(), 77)
	require.ErrorIs(t, err, ErrProxyManagedInUse)
	code, status := infraerrors.ToHTTP(err)
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "PROXY_MANAGED_IN_USE", status.Reason)
	require.Contains(t, status.Message, "revoke the landing node grant first")

	mock.ExpectQuery(`SELECT EXISTS\([\s\S]*berth_landing_node_grants`).WithArgs(int64(78)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
	mock.ExpectQuery(`SELECT EXISTS\([\s\S]*berth_marketplace_orders`).WithArgs(int64(78)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	err = market.CheckManagedProxyDeleteAllowed(context.Background(), 78)
	require.ErrorIs(t, err, ErrProxyManagedInUse)
	code, status = infraerrors.ToHTTP(err)
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "PROXY_MANAGED_IN_USE", status.Reason)
	require.Contains(t, status.Message, "terminate active rental orders first")
	require.NoError(t, mock.ExpectationsWereMet())
}
