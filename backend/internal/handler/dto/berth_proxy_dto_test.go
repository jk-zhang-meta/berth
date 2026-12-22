//go:build unit

package dto

import (
	"testing"

	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func TestProxyDTOIncludesCountryCodeAndEdgeLandingFlag(t *testing.T) {
	p := &service.Proxy{
		ID:              11,
		Name:            "edge-landing-us-u1",
		Protocol:        "https",
		Host:            "node-9.edge.internal",
		Port:            443,
		Status:          service.StatusActive,
		ExitCountryCode: "US",
	}

	got := ProxyFromService(p)
	require.NotNil(t, got)
	require.Equal(t, "US", got.CountryCode)
	require.True(t, got.IsEdgeLanding)

	gotAdmin := ProxyFromServiceAdmin(p)
	require.NotNil(t, gotAdmin)
	require.Equal(t, "US", gotAdmin.CountryCode)
	require.True(t, gotAdmin.IsEdgeLanding)

	gotWithCount := ProxyWithAccountCountFromServiceAdmin(&service.ProxyWithAccountCount{
		Proxy:        *p,
		AccountCount: 3,
	})
	require.NotNil(t, gotWithCount)
	require.Equal(t, "US", gotWithCount.CountryCode)
	require.True(t, gotWithCount.IsEdgeLanding)
}
