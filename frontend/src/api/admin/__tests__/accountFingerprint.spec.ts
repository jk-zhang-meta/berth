import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { runAccountFingerprintStream } from '../accountFingerprint'

const { refreshAuthTokens } = vi.hoisted(() => ({
  refreshAuthTokens: vi.fn()
}))

vi.mock('../../tokenRefresh', () => ({
  refreshAuthTokens
}))

describe('runAccountFingerprintStream 401 refresh retry', () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    localStorage.clear()
    refreshAuthTokens.mockReset()
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
  })

  it('refreshes auth tokens once on HTTP 401 and retries SSE stream fetch', async () => {
    localStorage.setItem('auth_token', 'expired-token')
    localStorage.setItem('refresh_token', 'refresh-tok-1')
    refreshAuthTokens.mockResolvedValueOnce({
      access_token: 'fresh-token',
      refresh_token: 'refresh-tok-2',
      expires_in: 3600,
      token_type: 'Bearer'
    })

    const encoder = new TextEncoder()
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode('data: {"type":"started","test_id":12}\n\n'))
        controller.close()
      }
    })

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ message: 'token expired' }), { status: 401 }))
      .mockResolvedValueOnce(new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } }))
    globalThis.fetch = fetchMock as typeof fetch

    const events: unknown[] = []
    await runAccountFingerprintStream(42, { model_id: 'claude-opus-4-6' }, (ev) => events.push(ev))

    expect(refreshAuthTokens).toHaveBeenCalledTimes(1)
    expect(refreshAuthTokens).toHaveBeenCalledWith({ failedAccessToken: 'expired-token' })
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect((fetchMock.mock.calls[1][1]?.headers as Record<string, string>).Authorization).toBe('Bearer fresh-token')
    expect(events).toEqual([{ type: 'started', test_id: 12 }])
  })

  it('propagates AbortError when cancelled during retried fetch instead of falling back to HTTP 401', async () => {
    localStorage.setItem('auth_token', 'expired-token')
    localStorage.setItem('refresh_token', 'refresh-tok-1')
    refreshAuthTokens.mockResolvedValueOnce({
      access_token: 'fresh-token',
      refresh_token: 'refresh-tok-2',
      expires_in: 3600,
      token_type: 'Bearer'
    })

    const controller = new AbortController()
    const abortErr = new DOMException('The operation was aborted.', 'AbortError')
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ message: 'token expired' }), { status: 401 }))
      .mockImplementationOnce(() => {
        controller.abort()
        return Promise.reject(abortErr)
      })
    globalThis.fetch = fetchMock as typeof fetch

    await expect(
      runAccountFingerprintStream(42, { model_id: 'claude-opus-4-6' }, () => {}, controller.signal)
    ).rejects.toMatchObject({ name: 'AbortError' })

    expect(refreshAuthTokens).toHaveBeenCalledTimes(1)
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('propagates AbortError when cancelled during token refresh and preserves 401 on non-abort refresh failure', async () => {
    localStorage.setItem('auth_token', 'expired-token')
    localStorage.setItem('refresh_token', 'refresh-tok-1')

    const controller = new AbortController()
    const abortErr = new DOMException('The operation was aborted.', 'AbortError')
    refreshAuthTokens.mockImplementationOnce(() => {
      controller.abort()
      return Promise.reject(abortErr)
    })
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ message: 'token expired' }), { status: 401 }))
    globalThis.fetch = fetchMock as typeof fetch

    await expect(
      runAccountFingerprintStream(42, { model_id: 'claude-opus-4-6' }, () => {}, controller.signal)
    ).rejects.toMatchObject({ name: 'AbortError' })

    // Non-abort refresh error still surfaces the original HTTP 401 message.
    refreshAuthTokens.mockRejectedValueOnce(new Error('refresh endpoint down'))
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ message: 'token expired' }), { status: 401 }))
    await expect(
      runAccountFingerprintStream(42, { model_id: 'claude-opus-4-6' }, () => {})
    ).rejects.toThrow('token expired')
  })
})
