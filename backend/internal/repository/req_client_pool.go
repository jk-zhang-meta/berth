package repository

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/proxyurl"
	"github.com/jk-zhang-meta/berth/internal/pkg/servertiming"
	"github.com/jk-zhang-meta/berth/internal/service"

	"github.com/imroc/req/v3"
)

// reqClientOptions 定义 req 客户端的构建参数
type reqClientOptions struct {
	ProxyURL    string        // 代理 URL（支持 http/https/socks5）
	Timeout     time.Duration // 请求超时时间
	Impersonate bool          // 是否模拟浏览器指纹（Chrome uTLS + H2 + 剥离导航头）
	ForceHTTP2  bool          // 是否强制使用 HTTP/2
}

// sharedReqClients 存储按配置参数缓存的 req 客户端实例
//
// 性能优化说明：
// 原实现在每次 OAuth 刷新时都创建新的 req.Client：
// 1. claude_oauth_service.go: 每次刷新创建新客户端
// 2. openai_oauth_service.go: 每次刷新创建新客户端
// 3. gemini_oauth_client.go: 每次刷新创建新客户端
//
// 新实现使用 sync.Map 缓存客户端：
// 1. 相同配置（代理+超时+模拟设置）复用同一客户端
// 2. 复用底层连接池，减少 TLS 握手开销
// 3. LoadOrStore 保证并发安全，避免重复创建
var sharedReqClients sync.Map

// getSharedReqClient 获取共享的 req 客户端实例
// 性能优化：相同配置复用同一客户端，避免重复创建
func getSharedReqClient(opts reqClientOptions) (*req.Client, error) {
	trimmed, _, err := proxyurl.Parse(opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	// Fail-closed BEFORE cache lookup so toggling EDGE_DATA_PLANE_STRICT=true
	// can never reuse a previously cached direct-egress client.
	if trimmed == "" && isEdgeDataPlaneStrict() {
		return nil, service.ErrCentralDirectEgressBlocked
	}

	key := buildReqClientKey(opts)
	if cached, ok := sharedReqClients.Load(key); ok {
		if c, ok := cached.(*req.Client); ok {
			return c, nil
		}
	}

	client := req.C().SetTimeout(opts.Timeout)
	if opts.ForceHTTP2 {
		client = client.EnableForceHTTP2()
	}
	if opts.Impersonate {
		// Upgrade privacy/backend-api client to consistent Chrome uTLS + H2 settings,
		// stripping navigation-only defaults and imroc/req's zh-CN Accept-Language so
		// Chrome TLS matches the browser/API headers cleanly.
		client = client.ImpersonateChrome().SetCookieJar(nil)
		client.Headers.Del("Upgrade-Insecure-Requests")
		client.Headers.Del("Sec-Fetch-User")
		client.Headers.Del("Pragma")
		client.Headers.Del("Cache-Control")
		client = client.
			SetCommonHeader("Accept-Language", "en-US,en;q=0.9").
			SetCommonHeader("Sec-Fetch-Site", "same-origin").
			SetCommonHeader("Sec-Fetch-Mode", "cors").
			SetCommonHeader("Sec-Fetch-Dest", "empty")
	}
	// Prevent cross-account TLS session ticket/PSK correlation across shared OAuth
	// and privacy HTTP clients (C-10). Applied after ImpersonateChrome() so uTLS
	// setup never re-enables session tickets or a shared ClientSessionCache.
	if tlsCfg := client.GetTLSClientConfig(); tlsCfg != nil {
		tlsCfg.SessionTicketsDisabled = true
		tlsCfg.ClientSessionCache = nil
	}
	if edgeRT := service.NewEdgeLandingRoundTripper(trimmed); edgeRT != nil {
		client.GetTransport().WrapRoundTripFunc(func(_ http.RoundTripper) req.HttpRoundTripFunc {
			return edgeRT.RoundTrip
		})
	} else if trimmed != "" {
		client.SetProxyURL(trimmed)
	}
	client = instrumentReqClient(client)

	actual, _ := sharedReqClients.LoadOrStore(key, client)
	if c, ok := actual.(*req.Client); ok {
		return c, nil
	}
	return client, nil
}

func instrumentReqClient(client *req.Client) *req.Client {
	if client == nil {
		return nil
	}
	client.GetTransport().WrapRoundTripFunc(func(rt http.RoundTripper) req.HttpRoundTripFunc {
		timed := servertiming.WrapRoundTripper(rt)
		return timed.RoundTrip
	})
	return client
}

func buildReqClientKey(opts reqClientOptions) string {
	return fmt.Sprintf("%s|%s|%t|%t",
		strings.TrimSpace(opts.ProxyURL),
		opts.Timeout.String(),
		opts.Impersonate,
		opts.ForceHTTP2,
	)
}

// CreatePrivacyReqClient creates an HTTP client for OpenAI privacy settings API
// This is exported for use by OpenAIPrivacyService
// Uses Chrome TLS fingerprint impersonation to bypass Cloudflare checks
func CreatePrivacyReqClient(proxyURL string) (*req.Client, error) {
	return getSharedReqClient(reqClientOptions{
		ProxyURL:    proxyURL,
		Timeout:     30 * time.Second,
		Impersonate: true, // Enable Chrome browser TLS fingerprint impersonation (see getSharedReqClient)
	})
}
