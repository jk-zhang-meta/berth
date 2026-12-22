package service

import (
	"context"
	"fmt"
)

// SetMarketplace installs the private-group boundary before serving account
// duplication or shadow creation. Legacy deployments retain upstream behavior.
func (s *adminServiceImpl) SetMarketplace(marketplace *MarketplaceService) {
	s.marketplace = marketplace
}

// Private account groups are capabilities for exactly one account. A new
// account must obtain its own private group; it cannot inherit the source's
// rentals or owner grants. Ordinary administrator groups retain their order.
func (s *adminServiceImpl) inheritableAccountGroupIDs(ctx context.Context, groupIDs []int64) ([]int64, error) {
	if s.marketplace == nil || len(groupIDs) == 0 {
		return groupIDs, nil
	}
	retained := make([]int64, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		managed, _, err := s.marketplace.GroupAccess(ctx, 0, groupID)
		if err != nil {
			return nil, fmt.Errorf("check private group inheritance: %w", err)
		}
		if !managed {
			retained = append(retained, groupID)
		}
	}
	return retained, nil
}

type accountGroupWriteValidator interface {
	ValidateAccountGroupWrite(ctx context.Context, accountID int64, groupIDs []int64) error
}

// validatePrivateAccountGroupWrite enforces Berth's private-group boundary
// BEFORE persisting account creation or updates (accountID == 0 rejects any
// group_id present in berth_account_groups so no orphan account rows are ever
// committed before BindGroups fails with 403 PRIVATE_GROUP_FORBIDDEN).
func (s *adminServiceImpl) validatePrivateAccountGroupWrite(ctx context.Context, accountID int64, groupIDs []int64) error {
	if s == nil || len(groupIDs) == 0 {
		return nil
	}
	if validator, ok := s.accountRepo.(accountGroupWriteValidator); ok && validator != nil {
		return validator.ValidateAccountGroupWrite(ctx, accountID, groupIDs)
	}
	if s.marketplace != nil {
		return s.marketplace.CheckForeignPrivateAccountGroups(ctx, accountID, groupIDs)
	}
	return nil
}
