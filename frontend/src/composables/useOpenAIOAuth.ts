import { getCurrentInstance, onBeforeUnmount, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAppStore } from '@/stores/app'
import { adminAPI } from '@/api/admin'
import { extractApiErrorMessage, extractI18nErrorMessage } from '@/utils/apiError'

export interface OpenAITokenInfo {
  access_token?: string
  refresh_token?: string
  client_id?: string
  auth_mode?: string
  device_id?: string
  id_token?: string
  token_type?: string
  expires_in?: number
  expires_at?: number
  scope?: string
  earliest_refresh_at?: string
  email?: string
  name?: string
  plan_type?: string
  subscription_expires_at?: string
  privacy_mode?: string
  // OpenAI specific IDs (extracted from ID Token)
  chatgpt_account_id?: string
  chatgpt_user_id?: string
  organization_id?: string
  [key: string]: unknown
}

export type OpenAIOAuthPlatform = 'openai'
export type OpenAIDeviceAuthStatus = 'idle' | 'pending' | 'complete' | 'expired' | 'error'

export function useOpenAIOAuth() {
  const appStore = useAppStore()
  const { t } = useI18n()
  const endpointPrefix = '/admin/openai'

  // Standard & SIWC OAuth state
  const authUrl = ref('')
  const sessionId = ref('')
  const oauthState = ref('')
  const siwcIsReauth = ref(false)
  const loading = ref(false)
  const error = ref('')

  // Codex Device Code Auth state
  const deviceSessionId = ref('')
  const deviceVerificationUrl = ref('')
  const deviceUserCode = ref('')
  const deviceInterval = ref(5)
  const deviceExpiresAt = ref(0)
  const deviceStatus = ref<OpenAIDeviceAuthStatus>('idle')
  const devicePolling = ref(false)

  let pollTimer: ReturnType<typeof setTimeout> | null = null
  let pollGeneration = 0

  const stopDeviceAuthPolling = () => {
    pollGeneration += 1
    if (pollTimer !== null) {
      clearTimeout(pollTimer)
      pollTimer = null
    }
    devicePolling.value = false
  }

  if (getCurrentInstance()) {
    onBeforeUnmount(() => {
      stopDeviceAuthPolling()
    })
  }

  // Reset state
  const resetState = () => {
    stopDeviceAuthPolling()
    authUrl.value = ''
    sessionId.value = ''
    oauthState.value = ''
    siwcIsReauth.value = false
    deviceSessionId.value = ''
    deviceVerificationUrl.value = ''
    deviceUserCode.value = ''
    deviceInterval.value = 5
    deviceExpiresAt.value = 0
    deviceStatus.value = 'idle'
    loading.value = false
    error.value = ''
  }

  // Generate auth URL for OpenAI OAuth
  const generateAuthUrl = async (
    proxyId?: number | null,
    redirectUri?: string
  ): Promise<boolean> => {
    loading.value = true
    authUrl.value = ''
    sessionId.value = ''
    oauthState.value = ''
    siwcIsReauth.value = false
    error.value = ''

    try {
      const payload: Record<string, unknown> = {}
      if (proxyId) {
        payload.proxy_id = proxyId
      }
      if (redirectUri) {
        payload.redirect_uri = redirectUri
      }

      const response = await adminAPI.accounts.generateAuthUrl(
        `${endpointPrefix}/generate-auth-url`,
        payload
      )
      authUrl.value = response.auth_url
      sessionId.value = response.session_id
      try {
        const parsed = new URL(response.auth_url)
        oauthState.value = parsed.searchParams.get('state') || ''
      } catch {
        oauthState.value = ''
      }
      return true
    } catch (err: any) {
      error.value = extractApiErrorMessage(err, t('admin.accounts.oauth.openai.failedToGenerateUrl'))
      appStore.showError(error.value)
      return false
    } finally {
      loading.value = false
    }
  }

  // Exchange auth code for tokens
  const exchangeAuthCode = async (
    code: string,
    currentSessionId: string,
    state: string,
    proxyId?: number | null
  ): Promise<OpenAITokenInfo | null> => {
    if (!code.trim() || !currentSessionId || !state.trim()) {
      error.value = 'Missing auth code, session ID, or state'
      return null
    }

    loading.value = true
    error.value = ''

    try {
      const payload: { session_id: string; code: string; state: string; proxy_id?: number } = {
        session_id: currentSessionId,
        code: code.trim(),
        state: state.trim()
      }
      if (proxyId) {
        payload.proxy_id = proxyId
      }

      const tokenInfo = await adminAPI.accounts.exchangeCode(`${endpointPrefix}/exchange-code`, payload)
      return tokenInfo as OpenAITokenInfo
    } catch (err: any) {
      error.value = extractI18nErrorMessage(
        err,
        t,
        'admin.accounts.oauth.openai.errors',
        t('admin.accounts.oauth.openai.failedToExchangeCode')
      )
      appStore.showError(error.value)
      return null
    } finally {
      loading.value = false
    }
  }

  // Start Codex Device Code Auth and run a setTimeout-chained poller until complete/expired/stopped.
  const startDeviceAuth = async (
    proxyId?: number | null,
    onComplete?: (tokenInfo: OpenAITokenInfo) => void
  ): Promise<boolean> => {
    stopDeviceAuthPolling()
    const activeGeneration = ++pollGeneration
    loading.value = true
    error.value = ''
    deviceSessionId.value = ''
    deviceVerificationUrl.value = ''
    deviceUserCode.value = ''
    deviceInterval.value = 5
    deviceExpiresAt.value = 0
    deviceStatus.value = 'idle'

    try {
      const payload: { proxy_id?: number } = {}
      if (proxyId) {
        payload.proxy_id = proxyId
      }

      const res = await adminAPI.accounts.startOpenAIDeviceAuth(
        payload,
        `${endpointPrefix}/device-auth/start`
      )
      if (activeGeneration !== pollGeneration) {
        return false
      }

      deviceSessionId.value = res.session_id
      deviceVerificationUrl.value = res.verification_url
      deviceUserCode.value = res.user_code
      deviceInterval.value = Math.max(1, res.interval || 5)
      deviceExpiresAt.value = res.expires_at
      deviceStatus.value = 'pending'
      devicePolling.value = true

      const scheduleNextPoll = (delaySeconds: number) => {
        if (activeGeneration !== pollGeneration) return
        if (pollTimer !== null) {
          clearTimeout(pollTimer)
          pollTimer = null
        }
        const delayMs = Math.max(1, delaySeconds) * 1000
        pollTimer = setTimeout(() => {
          pollTimer = null
          if (activeGeneration !== pollGeneration) return
          void pollOnce()
        }, delayMs)
      }

      const pollOnce = async () => {
        if (activeGeneration !== pollGeneration || !deviceSessionId.value) return
        const currentSessionId = deviceSessionId.value
        try {
          const pollPayload: { session_id: string; proxy_id?: number } = {
            session_id: currentSessionId
          }
          if (proxyId) {
            pollPayload.proxy_id = proxyId
          }
          const pollRes = await adminAPI.accounts.pollOpenAIDeviceAuth(
            pollPayload,
            `${endpointPrefix}/device-auth/poll`
          )
          if (activeGeneration !== pollGeneration) return

          if (pollRes.status === 'complete' && pollRes.token_info) {
            stopDeviceAuthPolling()
            deviceStatus.value = 'complete'
            onComplete?.(pollRes.token_info as OpenAITokenInfo)
            return
          }
          if (pollRes.status === 'expired') {
            stopDeviceAuthPolling()
            deviceStatus.value = 'expired'
            error.value = t('admin.accounts.oauth.openai.deviceCodeExpired')
            return
          }
          const nextInterval = Math.max(1, pollRes.interval || deviceInterval.value)
          deviceInterval.value = nextInterval
          scheduleNextPoll(nextInterval)
        } catch (err: any) {
          if (activeGeneration !== pollGeneration) return
          stopDeviceAuthPolling()
          deviceStatus.value = 'error'
          error.value = extractI18nErrorMessage(
            err,
            t,
            'admin.accounts.oauth.openai.errors',
            t('admin.accounts.oauth.openai.deviceCodePollFailed')
          )
          appStore.showError(error.value)
        }
      }

      scheduleNextPoll(deviceInterval.value)
      return true
    } catch (err: any) {
      if (activeGeneration !== pollGeneration) {
        return false
      }
      deviceStatus.value = 'error'
      error.value = extractI18nErrorMessage(
        err,
        t,
        'admin.accounts.oauth.openai.errors',
        t('admin.accounts.oauth.openai.deviceCodeStartFailed')
      )
      appStore.showError(error.value)
      return false
    } finally {
      if (activeGeneration === pollGeneration) {
        loading.value = false
      }
    }
  }

  // Generate Sign in with ChatGPT (SIWC) authorization URL (initial or reauth)
  const generateSIWCAuthUrl = async (options?: {
    proxyId?: number | null
    redirectUri?: string
    agentNameHint?: string
    accountId?: number
  }): Promise<boolean> => {
    loading.value = true
    authUrl.value = ''
    sessionId.value = ''
    oauthState.value = ''
    siwcIsReauth.value = false
    error.value = ''

    try {
      const payload: {
        proxy_id?: number
        redirect_uri?: string
        agent_name_hint?: string
        account_id?: number
      } = {}
      if (options?.proxyId) {
        payload.proxy_id = options.proxyId
      }
      if (options?.redirectUri) {
        payload.redirect_uri = options.redirectUri
      }
      if (options?.agentNameHint) {
        payload.agent_name_hint = options.agentNameHint
      }
      if (options?.accountId && options.accountId > 0) {
        payload.account_id = options.accountId
      }

      const response = await adminAPI.accounts.generateOpenAISIWCAuthUrl(
        payload,
        `${endpointPrefix}/siwc/generate-auth-url`
      )
      authUrl.value = response.auth_url
      sessionId.value = response.session_id
      siwcIsReauth.value = Boolean(response.is_reauth)
      if (response.state) {
        oauthState.value = response.state
      } else {
        try {
          const parsed = new URL(response.auth_url)
          oauthState.value = parsed.searchParams.get('state') || ''
        } catch {
          oauthState.value = ''
        }
      }
      return true
    } catch (err: any) {
      error.value = extractI18nErrorMessage(
        err,
        t,
        'admin.accounts.oauth.openai.errors',
        t('admin.accounts.oauth.openai.siwcFailedToGenerateUrl')
      )
      appStore.showError(error.value)
      return false
    } finally {
      loading.value = false
    }
  }

  // Exchange Sign in with ChatGPT (SIWC) authorization code for tokens
  const exchangeSIWCCode = async (params: {
    code: string
    sessionId: string
    state: string
    clientId?: string
    redirectUri?: string
    proxyId?: number | null
  }): Promise<OpenAITokenInfo | null> => {
    if (!params.code.trim() || !params.sessionId || !params.state.trim()) {
      error.value = 'Missing auth code, session ID, or state'
      return null
    }

    loading.value = true
    error.value = ''

    try {
      const payload: {
        session_id: string
        code: string
        state: string
        client_id?: string
        redirect_uri?: string
        proxy_id?: number
      } = {
        session_id: params.sessionId,
        code: params.code.trim(),
        state: params.state.trim()
      }
      if (params.clientId?.trim()) {
        payload.client_id = params.clientId.trim()
      }
      if (params.redirectUri?.trim()) {
        payload.redirect_uri = params.redirectUri.trim()
      }
      if (params.proxyId) {
        payload.proxy_id = params.proxyId
      }

      const tokenInfo = await adminAPI.accounts.exchangeOpenAISIWCCode(
        payload,
        `${endpointPrefix}/siwc/exchange-code`
      )
      return tokenInfo as OpenAITokenInfo
    } catch (err: any) {
      error.value = extractI18nErrorMessage(
        err,
        t,
        'admin.accounts.oauth.openai.errors',
        t('admin.accounts.oauth.openai.siwcFailedToExchangeCode')
      )
      appStore.showError(error.value)
      return null
    } finally {
      loading.value = false
    }
  }

  // Validate refresh token and get full token info
  // clientId: 指定 OAuth client_id（用于第三方渠道获取的 RT，如 app_LlGpXReQgckcGGUo2JrYvtJK）
  const validateRefreshToken = async (
    refreshToken: string,
    proxyId?: number | null,
    clientId?: string
  ): Promise<OpenAITokenInfo | null> => {
    if (!refreshToken.trim()) {
      error.value = 'Missing refresh token'
      return null
    }

    loading.value = true
    error.value = ''

    try {
      // Use dedicated refresh-token endpoint
      const tokenInfo = await adminAPI.accounts.refreshOpenAIToken(
        refreshToken.trim(),
        proxyId,
        `${endpointPrefix}/refresh-token`,
        clientId
      )
      return tokenInfo as OpenAITokenInfo
    } catch (err: any) {
      error.value = extractI18nErrorMessage(
        err,
        t,
        'admin.accounts.oauth.openai.errors',
        t('admin.accounts.oauth.openai.failedToValidateRT')
      )
      appStore.showError(error.value)
      return null
    } finally {
      loading.value = false
    }
  }

  // Build credentials for OpenAI OAuth account (aligned with backend BuildAccountCredentials)
  const buildCredentials = (tokenInfo: OpenAITokenInfo): Record<string, unknown> => {
    const creds: Record<string, unknown> = {
      access_token: tokenInfo.access_token,
      expires_at: tokenInfo.expires_at
    }

    // 仅在返回了新的 refresh_token 时才写入，防止用空值覆盖已有令牌
    if (tokenInfo.refresh_token) {
      creds.refresh_token = tokenInfo.refresh_token
    }
    if (tokenInfo.id_token) {
      creds.id_token = tokenInfo.id_token
    }
    if (tokenInfo.email) {
      creds.email = tokenInfo.email
    }
    if (tokenInfo.chatgpt_account_id) {
      creds.chatgpt_account_id = tokenInfo.chatgpt_account_id
    }
    if (tokenInfo.chatgpt_user_id) {
      creds.chatgpt_user_id = tokenInfo.chatgpt_user_id
    }
    if (tokenInfo.organization_id) {
      creds.organization_id = tokenInfo.organization_id
    }
    if (tokenInfo.plan_type) {
      creds.plan_type = tokenInfo.plan_type
    }
    if (tokenInfo.subscription_expires_at) {
      creds.subscription_expires_at = tokenInfo.subscription_expires_at
    }
    if (tokenInfo.client_id) {
      creds.client_id = tokenInfo.client_id
    }
    const authMode = typeof tokenInfo.auth_mode === 'string' ? tokenInfo.auth_mode.trim() : ''
    if (authMode) {
      creds.auth_mode = authMode
    }
    if (authMode.toLowerCase() === 'siwc') {
      if (tokenInfo.device_id) {
        creds.device_id = tokenInfo.device_id
      }
      if (tokenInfo.earliest_refresh_at) {
        creds.earliest_refresh_at = tokenInfo.earliest_refresh_at
      }
    }
    if (tokenInfo.scope) {
      creds.scope = tokenInfo.scope
    }

    return creds
  }

  // Build extra info from token response
  const buildExtraInfo = (tokenInfo: OpenAITokenInfo): Record<string, string> | undefined => {
    const extra: Record<string, string> = {}
    if (tokenInfo.email) {
      extra.email = tokenInfo.email
    }
    if (tokenInfo.name) {
      extra.name = tokenInfo.name
    }
    if (tokenInfo.privacy_mode) {
      extra.privacy_mode = tokenInfo.privacy_mode
    }
    return Object.keys(extra).length > 0 ? extra : undefined
  }

  return {
    // State
    authUrl,
    sessionId,
    oauthState,
    siwcIsReauth,
    deviceSessionId,
    deviceVerificationUrl,
    deviceUserCode,
    deviceInterval,
    deviceExpiresAt,
    deviceStatus,
    devicePolling,
    loading,
    error,
    // Methods
    resetState,
    stopDeviceAuthPolling,
    generateAuthUrl,
    exchangeAuthCode,
    startDeviceAuth,
    generateSIWCAuthUrl,
    exchangeSIWCCode,
    validateRefreshToken,
    buildCredentials,
    buildExtraInfo
  }
}
