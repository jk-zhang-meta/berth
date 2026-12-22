import { apiClient } from '@/api/client'

export interface EdgeProbeEntry {
  ingress_node_id: number
  ingress_node_name: string
  zone_slug: string
  browser_probe_base?: string
  cli_probe_base?: string
  route_hops: string[]
  estimated_rtt_ms: number
  probe_token: string
  expires_at: number
}

export interface EdgeProbeTargetPlan {
  mode: 'edge_direct' | 'central_fallback'
  proxy_id?: number
  landing_node_id?: number
  landing_node_name?: string
  exit_ip?: string
  exit_country_code?: string
  exit_timezone?: string
  status?: string
  entries: EdgeProbeEntry[]
}

export interface DirectEdgeProbeResult {
  mode: 'edge_direct'
  success: boolean
  latency_ms?: number
  client_to_ingress_ms?: number
  tunnel_ms?: number
  upstream_ms?: number
  upstream_status?: number
  ingress_node_name?: string
  landing_node_name?: string
  route_hops?: string[]
  ip_address?: string
  country_code?: string
  timezone?: string
  exit_checked_at?: number
  message: string
}

const INGRESS_PING_CACHE_TTL_MS = 60_000
const ingressPingCache = new Map<string, { rttMs: number; expiresAt: number }>()

async function timedFetch(
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<{ response: Response; elapsedMs: number }> {
  const controller = new AbortController()
  const timer = window.setTimeout(() => controller.abort(), timeoutMs)
  const start = performance.now()
  try {
    const response = await fetch(url, {
      ...init,
      mode: 'cors',
      cache: 'no-store',
      credentials: 'omit',
      signal: controller.signal
    })
    return { response, elapsedMs: Math.max(1, Math.round(performance.now() - start)) }
  } finally {
    window.clearTimeout(timer)
  }
}

async function measureIngressPingMs(baseUrl: string): Promise<number | null> {
  const now = Date.now()
  const cached = ingressPingCache.get(baseUrl)
  if (cached && cached.expiresAt > now) {
    return cached.rttMs
  }
  const pingUrl = `${baseUrl.replace(/\/+$/, '')}/edge/v1/probe/ping`
  try {
    // Warmup establishes TLS 1.3 + HTTP/2; second ping captures clean client->ingress RTT.
    const first = await timedFetch(pingUrl, { method: 'GET' }, 3500)
    if (!first.response.ok && first.response.status !== 204) {
      return null
    }
    let measured = first.elapsedMs
    try {
      const second = await timedFetch(pingUrl, { method: 'GET' }, 3000)
      if (second.response.ok || second.response.status === 204) {
        measured = second.elapsedMs
      }
    } catch {
      // Keep warmup RTT if second ping times out transiently.
    }
    ingressPingCache.set(baseUrl, { rttMs: measured, expiresAt: Date.now() + INGRESS_PING_CACHE_TTL_MS })
    return measured
  } catch {
    return null
  }
}

export interface BrowserDirectEdgeProbeOptions {
  isAdmin?: boolean
  landingNodeId?: number
}

export async function fetchAdminProxyProbePlan(proxyId: number): Promise<EdgeProbeTargetPlan> {
  const { data } = await apiClient.post<EdgeProbeTargetPlan>('/admin/network/probe-plan', {
    proxy_id: proxyId
  })
  return data
}

export async function fetchUserProxyProbePlan(
  proxyId: number,
  landingNodeId?: number
): Promise<EdgeProbeTargetPlan | null> {
  const payload: { proxy_id: number; landing_node_id?: number } = { proxy_id: proxyId }
  if (landingNodeId && landingNodeId > 0) {
    payload.landing_node_id = landingNodeId
  }
  const { data } = await apiClient.post<{ targets?: EdgeProbeTargetPlan[] }>(
    '/user/landing-nodes/probe-plan',
    payload
  )
  const targets = data?.targets || []
  if (targets.length === 0) {
    return null
  }
  const byProxy = targets.find((item) => item.proxy_id === proxyId)
  if (byProxy) return byProxy
  if (landingNodeId && landingNodeId > 0) {
    const byNode = targets.find((item) => item.landing_node_id === landingNodeId)
    if (byNode) return byNode
  }
  return targets[0] ?? null
}

/**
 * Executes a real browser-origin `gstatic/generate_204` probe through the lowest-RTT
 * HTTPS Ingress node directly from the user's current network location.
 *
 * Returns `null` when the proxy is not an Edge Landing proxy (`central_fallback`) or
 * no HTTPS Ingress node is directly reachable from the browser so the caller can
 * transparently fall back to Central's `/admin/proxies/:id/test`.
 */
export async function runBrowserDirectEdgeProbe(
  proxyId: number,
  options?: BrowserDirectEdgeProbeOptions
): Promise<DirectEdgeProbeResult | null> {
  let plan: EdgeProbeTargetPlan | null
  try {
    plan = options?.isAdmin === false
      ? await fetchUserProxyProbePlan(proxyId, options.landingNodeId)
      : await fetchAdminProxyProbePlan(proxyId)
  } catch {
    return null
  }
  if (!plan || plan.mode !== 'edge_direct') {
    return null
  }

  const browserEntries = (plan.entries || []).filter(
    (entry) => typeof entry.browser_probe_base === 'string' && entry.browser_probe_base.startsWith('https://')
  )
  if (browserEntries.length === 0) {
    return null
  }

  const uniqueBases = [...new Set(browserEntries.map((e) => e.browser_probe_base as string))]
  const pingPairs = await Promise.all(
    uniqueBases.map(async (base) => [base, await measureIngressPingMs(base)] as const)
  )
  const pingByBase = new Map<string, number>()
  for (const [base, rtt] of pingPairs) {
    if (rtt !== null) {
      pingByBase.set(base, rtt)
    }
  }
  if (pingByBase.size === 0) {
    return null
  }

  const ranked = browserEntries
    .filter((entry) => pingByBase.has(entry.browser_probe_base as string))
    .sort((a, b) => {
      const scoreA = (pingByBase.get(a.browser_probe_base as string) ?? 9999) + (a.estimated_rtt_ms || 0)
      const scoreB = (pingByBase.get(b.browser_probe_base as string) ?? 9999) + (b.estimated_rtt_ms || 0)
      return scoreA - scoreB
    })

  let lastFailure: DirectEdgeProbeResult | null = null
  for (const entry of ranked.slice(0, 2)) {
    const base = (entry.browser_probe_base as string).replace(/\/+$/, '')
    const pingMs = pingByBase.get(base) ?? 1
    try {
      const { response, elapsedMs } = await timedFetch(
        `${base}/edge/v1/probe/204`,
        {
          method: 'GET',
          headers: {
            'X-Berth-Probe-Token': entry.probe_token
          }
        },
        10_000
      )
      const payload = (await response.json().catch(() => null)) as {
        ok?: boolean
        ingress_node_name?: string
        landing_node_name?: string
        route_hops?: string[]
        upstream_status?: number
        tunnel_ms?: number
        upstream_ms?: number
        edge_total_ms?: number
        error?: string
      } | null

      if (response.ok && payload?.ok) {
        const edgeTotalMs = typeof payload.edge_total_ms === 'number' ? payload.edge_total_ms : 0
        const tunnelMs = typeof payload.tunnel_ms === 'number' ? payload.tunnel_ms : 0
        const upstreamMs = typeof payload.upstream_ms === 'number' ? payload.upstream_ms : 0
        const clientToIngressMs =
          elapsedMs > edgeTotalMs ? Math.max(1, elapsedMs - edgeTotalMs) : pingMs
        const ingressName = payload.ingress_node_name || entry.ingress_node_name
        const hops = payload.route_hops && payload.route_hops.length > 0 ? payload.route_hops : entry.route_hops
        const statusCode = payload.upstream_status || 204
        const message = `本机经 ${ingressName} 实测 gstatic ${statusCode}：总 ${elapsedMs}ms（本机→入口 ${clientToIngressMs}ms · 隧道 ${tunnelMs}ms · 出口→gstatic ${upstreamMs}ms）`
        return {
          mode: 'edge_direct',
          success: true,
          latency_ms: elapsedMs,
          client_to_ingress_ms: clientToIngressMs,
          tunnel_ms: tunnelMs,
          upstream_ms: upstreamMs,
          upstream_status: statusCode,
          ingress_node_name: ingressName,
          landing_node_name: payload.landing_node_name || plan.landing_node_name,
          route_hops: hops,
          ip_address: plan.exit_ip,
          country_code: plan.exit_country_code,
          timezone: plan.exit_timezone,
          exit_checked_at: Math.floor(Date.now() / 1000),
          message
        }
      }
      lastFailure = {
        mode: 'edge_direct',
        success: false,
        ingress_node_name: entry.ingress_node_name,
        landing_node_name: plan.landing_node_name,
        route_hops: entry.route_hops,
        message: payload?.error || `经 ${entry.ingress_node_name} 探测 gstatic 失败 (HTTP ${response.status})`
      }
    } catch (err: any) {
      lastFailure = {
        mode: 'edge_direct',
        success: false,
        ingress_node_name: entry.ingress_node_name,
        landing_node_name: plan.landing_node_name,
        route_hops: entry.route_hops,
        message: `经 ${entry.ingress_node_name} 连接失败: ${err?.message || 'timeout'}`
      }
    }
  }
  return lastFailure
}
