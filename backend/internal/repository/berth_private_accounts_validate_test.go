//go:build unit

package repository

import (
	"context"
	"net/http"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

func TestValidateAccountGroupWritePreCreateAndUpdate(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	repo := newAccountRepositoryWithSQL(nil, db, nil)

	t.Run("pre-create rejects any group in berth_account_groups", func(t *testing.T) {
		mock.ExpectQuery(`SELECT EXISTS\(\s*SELECT 1 FROM berth_account_groups\s+WHERE group_id = ANY\(\$1\)\s*\)`).
			WithArgs(pq.Array([]int64{31})).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

		err := repo.ValidateAccountGroupWrite(context.Background(), 0, []int64{31})
		require.Error(t, err)
		require.Equal(t, http.StatusForbidden, infraerrors.Code(err))
		require.Equal(t, "PRIVATE_GROUP_FORBIDDEN", infraerrors.Reason(err))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("pre-create allows shared non-private groups", func(t *testing.T) {
		mock.ExpectQuery(`SELECT EXISTS\(\s*SELECT 1 FROM berth_account_groups\s+WHERE group_id = ANY\(\$1\)\s*\)`).
			WithArgs(pq.Array([]int64{7})).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))

		require.NoError(t, repo.ValidateAccountGroupWrite(context.Background(), 0, []int64{7}))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("update rejects foreign private group and allows own private group", func(t *testing.T) {
		mock.ExpectQuery(`SELECT EXISTS\(\s*SELECT 1 FROM berth_account_groups\s+WHERE group_id = ANY\(\$1\) AND account_id <> \$2\s*\)`).
			WithArgs(pq.Array([]int64{31}), int64(99)).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))

		err := repo.ValidateAccountGroupWrite(context.Background(), 99, []int64{31})
		require.Equal(t, http.StatusForbidden, infraerrors.Code(err))
		require.Equal(t, "PRIVATE_GROUP_FORBIDDEN", infraerrors.Reason(err))

		mock.ExpectQuery(`SELECT EXISTS\(\s*SELECT 1 FROM berth_account_groups\s+WHERE group_id = ANY\(\$1\) AND account_id <> \$2\s*\)`).
			WithArgs(pq.Array([]int64{31}), int64(26)).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))

		require.NoError(t, repo.ValidateAccountGroupWrite(context.Background(), 26, []int64{31}))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("ignores undefined_table 42P01 in minimal test schemas", func(t *testing.T) {
		mock.ExpectQuery(`SELECT EXISTS`).
			WithArgs(pq.Array([]int64{31})).
			WillReturnError(&pq.Error{Code: "42P01"})

		require.NoError(t, repo.ValidateAccountGroupWrite(context.Background(), 0, []int64{31}))
		require.NoError(t, mock.ExpectationsWereMet())
	})
}
