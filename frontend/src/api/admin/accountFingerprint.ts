import { apiClient, buildApiUrl } from '../client'
import { ADMIN_UI_REQUEST_HEADER, USER_UI_REQUEST_HEADER, shouldMarkAdminUIRequest, shouldMarkUserUIRequest } from '../adminUIRequest'
import type {
  AccountFingerprintRecord,
  FingerprintBankStatus,
  FingerprintProgressEvent,
  PaginatedResponse
} from '@/types'

export async function getBankStatus(load: boolean = true): Promise<FingerprintBankStatus> {
  const { data } = await apiClient.get<FingerprintBankStatus>('/admin/accounts/fingerprint/bank', {
    params: { load: load ? '1' : '0' }
  })
  return data
}

export async function refreshBank(): Promise<FingerprintBankStatus> {
  const { data } = await apiClient.post<FingerprintBankStatus>('/admin/accounts/fingerprint/bank/refresh', {}, {
    timeout: 120000
  })
  return data
}

export async function listByAccount(
  accountId: number,
  params?: { page?: number; page_size?: number; model_id?: string; exclude_cancelled?: string },
  signal?: AbortSignal
): Promise<PaginatedResponse<AccountFingerprintRecord>> {
  const { data } = await apiClient.get<PaginatedResponse<AccountFingerprintRecord>>(
    `/admin/accounts/${accountId}/fingerprint-tests`,
    { params, signal }
  )
  return data
}

export async function deleteByAccount(accountId: number, testId: number): Promise<{ deleted: boolean; id: number }> {
  const { data } = await apiClient.delete<{ deleted: boolean; id: number }>(
    `/admin/accounts/${accountId}/fingerprint-tests/${testId}`
  )
  return data
}

export async function runAccountFingerprintStream(
  accountId: number,
  payload: { model_id?: string; idempotency_key?: string },
  onEvent: (event: FingerprintProgressEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  const url = buildApiUrl(`/admin/accounts/${accountId}/fingerprint-tests`)
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'text/event-stream'
  }
  const token = localStorage.getItem('auth_token')
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  if (shouldMarkAdminUIRequest(url)) {
    headers[ADMIN_UI_REQUEST_HEADER] = '1'
  }
  if (shouldMarkUserUIRequest(url)) {
    headers[USER_UI_REQUEST_HEADER] = '1'
  }

  const response = await fetch(url, {
    method: 'POST',
    headers,
    credentials: 'include',
    body: JSON.stringify(payload),
    signal
  })

  if (!response.ok) {
    let message = `HTTP ${response.status}`
    try {
      const json = (await response.json()) as { message?: string; error?: string }
      if (json?.message) message = json.message
      else if (json?.error) message = json.error
    } catch {
      // keep HTTP status fallback
    }
    throw new Error(message)
  }

  const reader = response.body?.getReader()
  if (!reader) {
    throw new Error('Streaming response body is unavailable')
  }
  const decoder = new TextDecoder()
  let buffer = ''
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    const lines = buffer.split('\n')
    buffer = lines.pop() ?? ''
    for (const rawLine of lines) {
      const line = rawLine.trim()
      if (!line.startsWith('data:')) continue
      const jsonStr = line.slice(5).trim()
      if (!jsonStr) continue
      try {
        const event = JSON.parse(jsonStr) as FingerprintProgressEvent
        onEvent(event)
      } catch {
        // skip malformed chunk
      }
    }
  }
  buffer += decoder.decode()
  const tail = buffer.trim()
  if (tail.startsWith('data:')) {
    const jsonStr = tail.slice(5).trim()
    if (jsonStr) {
      try {
        const event = JSON.parse(jsonStr) as FingerprintProgressEvent
        onEvent(event)
      } catch {
        // ignore trailing incomplete chunk
      }
    }
  }
}

export const accountFingerprintAPI = {
  getBankStatus,
  refreshBank,
  listByAccount,
  deleteByAccount,
  runAccountFingerprintStream
}

export default accountFingerprintAPI
