import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const postMock = vi.fn()

vi.mock('@/api/client', () => ({
  apiClient: {
    post: (...args: unknown[]) => postMock(...args)
  }
}))

import { runBrowserDirectEdgeProbe } from '../edgeDirectProbe'

describe('runBrowserDirectEdgeProbe', () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    postMock.mockReset()
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
  })

  it('returns null on central_fallback proxies so caller uses backend testProxy', async () => {
    postMock.mockResolvedValueOnce({
      data: { mode: 'central_fallback', proxy_id: 7, entries: [] }
    })
    const res = await runBrowserDirectEdgeProbe(7)
    expect(res).toBeNull()
  })

  it('races HTTPS ingress pings, selects best ingress, and returns gstatic 204 breakdown', async () => {
    postMock.mockResolvedValueOnce({
      data: {
        mode: 'edge_direct',
        proxy_id: 53,
        landing_node_id: 10,
        landing_node_name: 'houston(zongze)',
        exit_ip: '68.77.201.112',
        exit_country_code: 'US',
        exit_timezone: 'America/Chicago',
        entries: [
          {
            ingress_node_id: 5,
            ingress_node_name: 'hyonix-hk',
            zone_slug: 'overseas',
            browser_probe_base: 'https://hyonix-hk.itachi.fans',
            route_hops: ['hyonix-hk', 'hyonix-la', 'houston(zongze)'],
            estimated_rtt_ms: 190,
            probe_token: 'tok-hk',
            expires_at: 1800000000
          },
          {
            ingress_node_id: 8,
            ingress_node_name: 'hyonix-la',
            zone_slug: 'overseas',
            browser_probe_base: 'https://hyonix-la.itachi.fans',
            route_hops: ['hyonix-la', 'houston(zongze)'],
            estimated_rtt_ms: 35,
            probe_token: 'tok-la',
            expires_at: 1800000000
          }
        ]
      }
    })

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.endsWith('/edge/v1/probe/ping')) {
        return new Response(null, { status: 204 })
      }
      if (url === 'https://hyonix-la.itachi.fans/edge/v1/probe/204') {
        expect((init?.headers as Record<string, string>)['X-Berth-Probe-Token']).toBe('tok-la')
        return new Response(
          JSON.stringify({
            ok: true,
            ingress_node_name: 'hyonix-la',
            landing_node_name: 'houston(zongze)',
            route_hops: ['hyonix-la', 'houston(zongze)'],
            upstream_status: 204,
            tunnel_ms: 36,
            upstream_ms: 12,
            edge_total_ms: 48
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      }
      throw new Error(`unexpected fetch url: ${url}`)
    })
    globalThis.fetch = fetchMock as unknown as typeof fetch

    const res = await runBrowserDirectEdgeProbe(53)
    expect(res).not.toBeNull()
    expect(res?.success).toBe(true)
    expect(res?.ingress_node_name).toBe('hyonix-la')
    expect(res?.upstream_status).toBe(204)
    expect(res?.tunnel_ms).toBe(36)
    expect(res?.upstream_ms).toBe(12)
    expect(res?.ip_address).toBe('68.77.201.112')
    expect(res?.message).toContain('gstatic 204')
    expect(res?.message).toContain('hyonix-la')
  })

  it('routes non-admin direct probe through POST /user/landing-nodes/probe-plan', async () => {
    postMock.mockResolvedValueOnce({
      data: {
        targets: [
          {
            mode: 'edge_direct',
            proxy_id: 77,
            landing_node_id: 10,
            landing_node_name: 'houston(zongze)',
            exit_ip: '',
            exit_country_code: 'US',
            exit_timezone: 'America/Chicago',
            entries: [
              {
                ingress_node_id: 8,
                ingress_node_name: 'hyonix-la',
                zone_slug: 'overseas',
                browser_probe_base: 'https://hyonix-la.itachi.fans',
                route_hops: ['hyonix-la', 'houston(zongze)'],
                estimated_rtt_ms: 35,
                probe_token: 'tok-user',
                expires_at: 1800000000
              }
            ]
          }
        ]
      }
    })

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/edge/v1/probe/ping')) {
        return new Response(null, { status: 204 })
      }
      return new Response(
        JSON.stringify({
          ok: true,
          ingress_node_name: 'hyonix-la',
          landing_node_name: 'houston(zongze)',
          route_hops: ['hyonix-la', 'houston(zongze)'],
          upstream_status: 204,
          tunnel_ms: 20,
          upstream_ms: 10,
          edge_total_ms: 30
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      )
    })
    globalThis.fetch = fetchMock as unknown as typeof fetch

    const res = await runBrowserDirectEdgeProbe(77, { isAdmin: false })
    expect(postMock).toHaveBeenCalledWith('/user/landing-nodes/probe-plan', { proxy_id: 77 })
    expect(res).not.toBeNull()
    expect(res?.success).toBe(true)
    expect(res?.ip_address).toBe('')
  })
})
