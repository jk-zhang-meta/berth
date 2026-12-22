import { platformLabel } from '@/utils/platformColors'
import { normalizePlanType, openAIPlanTypeLabel } from '@/utils/planType'
import type { AccountListItem } from '@/types'

function firstString(...values: unknown[]): string {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim()
  }
  return ''
}

function isFutureTimestamp(ts?: string | null): boolean {
  if (!ts) return false
  const ms = new Date(ts).getTime()
  return Number.isFinite(ms) && ms > Date.now()
}

const GROK_QUOTA_SIGNAL_MAX_AGE_MS = 24 * 60 * 60 * 1000
const GROK_QUOTA_SIGNAL_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000

function isGrokQuotaTimestampFresh(raw: unknown): boolean {
  const value = String(raw || '').trim()
  if (!value) return false
  const observedAt = Date.parse(value)
  if (!Number.isFinite(observedAt)) return false
  const age = Date.now() - observedAt
  return age <= GROK_QUOTA_SIGNAL_MAX_AGE_MS && age >= -GROK_QUOTA_SIGNAL_MAX_FUTURE_SKEW_MS
}

function isGrok45ResponsesQuotaModel(model: unknown): boolean {
  const value = String(model || '')
    .trim()
    .toLowerCase()
    .replace(/^(x-ai|xai)\//, '')
  return value === 'grok-4.5' || value.startsWith('grok-4.5-')
}

function grok45ResponsesPlanIsHeavy(snapshot: Record<string, unknown> | undefined): boolean {
  if (!snapshot) return false
  const hint = normalizePlanType(typeof snapshot.plan_from_45_responses === 'string' ? snapshot.plan_from_45_responses : '')
  if (hint === 'supergrokheavy' && isGrokQuotaTimestampFresh(snapshot.plan_from_45_responses_at)) {
    return true
  }
  const observedAt = snapshot.last_headers_seen_at || snapshot.updated_at
  const reqLimit = Number((snapshot.requests as Record<string, unknown> | undefined)?.limit ?? 0)
  const tokLimit = Number((snapshot.tokens as Record<string, unknown> | undefined)?.limit ?? 0)
  return (
    isGrok45ResponsesQuotaModel(snapshot.model) &&
    isGrokQuotaTimestampFresh(observedAt) &&
    (reqLimit >= 8300 || tokLimit >= 53_000_000)
  )
}

export function formatFirstTokenMs(ms?: number | null): string {
  if (ms == null || !Number.isFinite(ms) || ms <= 0) return '--'
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`
  return `${Math.round(ms)}ms`
}

export type FirstTokenTone = 'none' | 'good' | 'ok' | 'slow' | 'bad'

// Chat/streaming UX for TTFT (Together AI TTFT docs; NVIDIA GenAI-Perf;
// RAIL-style <500ms). Usage-table 10s buckets are for whole-request logs.
export function firstTokenTone(ms?: number | null): FirstTokenTone {
  if (ms == null || !Number.isFinite(ms) || ms <= 0) return 'none'
  if (ms < 500) return 'good'
  if (ms < 1000) return 'ok'
  if (ms < 2000) return 'slow'
  return 'bad'
}

export function providerMark(platform: string): string {
  const ch = platformLabel(platform).trim().charAt(0)
  return ch ? ch.toUpperCase() : '?'
}

export function accountEmail(
  account: Pick<AccountListItem, 'name' | 'extra' | 'credentials' | 'parent_email'>
): string {
  const extra = (account.extra || {}) as Record<string, unknown>
  const cred = (account.credentials || {}) as Record<string, unknown>
  return (
    firstString(extra.email_address, extra.email, cred.email, account.parent_email, account.name) ||
    account.name
  )
}

export function accountPlan(
  account: Pick<AccountListItem, 'credentials' | 'extra' | 'parent_plan_type'> &
    Partial<Pick<AccountListItem, 'platform'>>
): string {
  const extra = (account.extra || {}) as Record<string, unknown>
  const cred = (account.credentials || {}) as Record<string, unknown>
  const platform = account.platform

  // Antigravity tiers from load_code_assist.paidTier / currentTier
  const lca = extra.load_code_assist as Record<string, unknown> | undefined
  if (lca && typeof lca === 'object') {
    const paidTier = lca.paidTier as Record<string, unknown> | undefined
    const currentTier = lca.currentTier as Record<string, unknown> | undefined
    const tierId = firstString(paidTier?.id, currentTier?.id).toLowerCase()
    if (tierId === 'g1-ultra-tier') return 'Ultra'
    if (tierId === 'g1-pro-tier') return 'Pro'
    if (tierId === 'free-tier') return 'Free'
  }

  const billing = extra.grok_billing_snapshot as Record<string, unknown> | undefined
  const usage = extra.grok_usage_snapshot as Record<string, unknown> | undefined
  const legacyQuota = extra.grok_quota_snapshot as Record<string, unknown> | undefined
  const quotaSnapshot = usage || legacyQuota

  let raw = ''
  if (platform === 'grok' || cred.subscription_tier || billing?.plan || quotaSnapshot) {
    const credTier = firstString(cred.subscription_tier)
    const credKey = normalizePlanType(credTier)
    const billingPlan = firstString(billing?.plan)
    const billingKey = normalizePlanType(billingPlan)
    if (credKey && credKey !== 'supergrokpro') {
      raw = credTier
    } else if (
      grok45ResponsesPlanIsHeavy(quotaSnapshot) &&
      (credKey === 'supergrokpro' || billingKey === 'supergrok' || billingKey === 'supergrokpro')
    ) {
      raw = 'SuperGrok Heavy'
    } else if (credKey === 'supergrokpro') {
      raw = billingPlan || 'SuperGrok'
    } else {
      raw = firstString(
        billingPlan,
        usage?.subscription_tier,
        legacyQuota?.subscription_tier,
        extra.subscription_tier,
        cred.plan_type,
        account.parent_plan_type
      )
    }
  } else {
    raw = firstString(
      cred.plan_type,
      account.parent_plan_type,
      extra.subscription_tier
    )
  }

  if (!raw) return '--'
  const key = normalizePlanType(raw)
  if (platform === 'openai') {
    const openAILabel = openAIPlanTypeLabel(raw)
    if (openAILabel) return openAILabel
  }
  switch (key) {
    case 'plus':
      return 'Plus'
    case 'team':
    case 'selfservebusinessusagebased':
      return 'Business'
    case 'selfservebusinessprolite':
      return 'Business Premium'
    case 'business':
      return 'Business'
    case 'enterprise':
    case 'ent26':
    case 'enterprisecbpusagebased':
      return 'Enterprise'
    case 'enterprisecbpautomation':
      return 'Enterprise (Automation)'
    case 'edu':
      return 'Edu'
    case 'eduplus':
      return 'Edu Plus'
    case 'edupro':
      return 'Edu Pro'
    case 'go':
      return 'Go'
    case 'prolite':
      return 'Pro 100'
    case 'promax':
      return 'Pro 500'
    case 'chatgptpro':
    case 'pro':
      return 'Pro'
    case 'free':
    case 'freetier':
    case 'basic':
      return platform === 'grok' ? 'Grok Free' : 'Free'
    case 'supergrok':
      return 'SuperGrok'
    case 'supergroklite':
      return 'SuperGrok Lite'
    case 'supergrokplus':
      return 'SuperGrok Plus'
    case 'supergrokheavy':
      return 'SuperGrok Heavy'
    case 'heavy':
      return 'Heavy'
    case 'xbasic':
      return 'X Basic'
    default:
      if (key.includes('ultra')) return 'Ultra'
      if (key.startsWith('pro')) return 'Pro'
      return raw
  }
}

export function planClass(plan: string): string {
  const lower = plan.toLowerCase()
  if (
    lower === 'plus' ||
    lower === 'team' ||
    lower.startsWith('business') ||
    lower === 'supergrok' ||
    lower === 'supergrok lite' ||
    lower === 'supergrok plus'
  ) {
    return 'plan-plus'
  }
  if (
    lower === 'pro' ||
    lower.startsWith('pro ') ||
    lower === 'ultra' ||
    lower.includes('heavy') ||
    lower.startsWith('enterprise')
  ) {
    return 'plan-pro'
  }
  return 'plan-other'
}

export function cardStatusKind(
  account: Pick<AccountListItem, 'status' | 'schedulable' | 'rate_limit_reset_at'> &
    Partial<Pick<AccountListItem, 'overload_until' | 'temp_unschedulable_until'>>
): string {
  if (account.status === 'error') return 'error'
  if (
    isFutureTimestamp(account.rate_limit_reset_at) ||
    isFutureTimestamp(account.overload_until) ||
    isFutureTimestamp(account.temp_unschedulable_until)
  ) {
    return 'rate-limited'
  }
  if (account.status === 'inactive' || !account.schedulable) return 'inactive'
  return 'active'
}

export function formatCompactCount(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value)) return '--'
  const amount = Number(value) || 0
  const sign = amount < 0 ? '-' : ''
  const size = Math.abs(amount)
  if (size >= 1e9) return `${sign}${(size / 1e9).toFixed(2)}B`
  if (size >= 1e6) return `${sign}${(size / 1e6).toFixed(1)}M`
  if (size >= 1e3) return `${sign}${(size / 1e3).toFixed(1)}K`
  return `${sign}${size}`
}

export function formatCostNumber(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(Number(value))) return '--'
  const number = Number(value)
  const digits = number > 0 && number < 0.01 ? 6 : 2
  return number.toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: digits
  })
}

export function hasUsageWindows(account: Pick<AccountListItem, 'platform' | 'type'>): boolean {
  if (account.platform === 'gemini') return true
  if (
    account.platform === 'kimi' ||
    account.platform === 'zhipu' ||
    account.platform === 'deepseek' ||
    account.platform === 'minimax'
  ) {
    return true
  }
  return account.type === 'oauth' || account.type === 'setup-token'
}
