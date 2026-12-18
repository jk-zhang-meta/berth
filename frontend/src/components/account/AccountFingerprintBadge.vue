<template>
  <button
    type="button"
    class="fp-badge-trigger group inline-flex max-w-full items-center gap-2 rounded-xl border px-2.5 py-1.5 text-left transition-all focus:outline-none focus:ring-2 focus:ring-primary-500/40"
    :class="containerToneClass"
    :title="tooltipText"
    data-testid="account-fingerprint-badge"
    @click.stop="emit('open')"
  >
    <span class="relative flex h-2 w-2 shrink-0">
      <span
        v-if="isRunning"
        class="absolute inline-flex h-full w-full animate-ping rounded-full bg-blue-400 opacity-75"
      />
      <span class="relative inline-flex h-2 w-2 rounded-full" :class="dotClass" />
    </span>
    <span class="min-w-0 flex-1">
      <span class="flex items-center gap-1.5 text-xs font-semibold leading-tight" :class="labelToneClass">
        <span class="truncate">{{ statusLabel }}</span>
        <span
          v-if="confidenceText"
          class="shrink-0 rounded-md bg-black/5 px-1 py-0.5 font-mono text-[10px] font-semibold dark:bg-white/10"
        >
          {{ confidenceText }}
        </span>
      </span>
      <span
        v-if="!compact && metaLine"
        class="mt-0.5 block truncate text-[11px] leading-tight text-gray-500 dark:text-gray-400"
      >
        {{ metaLine }}
      </span>
    </span>
  </button>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { AccountFingerprintSummary } from '@/types'
import { formatRelativeTime } from '@/utils/format'

const props = withDefaults(
  defineProps<{
    summary?: AccountFingerprintSummary | null
    compact?: boolean
  }>(),
  {
    summary: null,
    compact: false
  }
)

const emit = defineEmits<{
  (e: 'open'): void
}>()

const { t } = useI18n()

const isRunning = computed(() => props.summary?.status === 'running')

const verdictKey = computed(() => {
  if (!props.summary) return 'untested'
  if (props.summary.status === 'running') return 'running'
  if (props.summary.status === 'failed') return 'failed'
  return props.summary.verdict || 'inconclusive'
})

const statusLabel = computed(() => {
  switch (verdictKey.value) {
    case 'running':
      return t('admin.accounts.fingerprint.verdicts.running')
    case 'matched':
      return t('admin.accounts.fingerprint.verdicts.matched')
    case 'suspected_substitution':
      return t('admin.accounts.fingerprint.verdicts.suspectedSubstitution')
    case 'suspicious_sequence':
      return t('admin.accounts.fingerprint.verdicts.suspiciousSequence')
    case 'inconclusive':
      return t('admin.accounts.fingerprint.verdicts.inconclusive')
    case 'unlisted_reference':
      return t('admin.accounts.fingerprint.verdicts.unlistedReference')
    case 'unscorable':
      return t('admin.accounts.fingerprint.verdicts.unscorable')
    case 'failed':
      return t('admin.accounts.fingerprint.verdicts.failed')
    default:
      return t('admin.accounts.fingerprint.verdicts.untested')
  }
})

const confidenceText = computed(() => {
  const c = props.summary?.confidence
  if (typeof c !== 'number' || !Number.isFinite(c)) return ''
  return `${Math.round(c * 100)}%`
})

const metaLine = computed(() => {
  const s = props.summary
  if (!s) return t('admin.accounts.fingerprint.clickToDetect')
  const modelText =
    s.verdict === 'suspected_substitution' && s.predicted_display_name
      ? `${s.requested_model} → ${s.predicted_display_name}`
      : s.requested_model || s.predicted_display_name || ''
  const when = s.finished_at || s.created_at
  const rel = when ? formatRelativeTime(when) : ''
  return [modelText, rel].filter(Boolean).join(' · ')
})

const tooltipText = computed(() => {
  const s = props.summary
  if (!s) return t('admin.accounts.fingerprint.clickToDetect')
  const parts = [statusLabel.value]
  if (s.requested_model) parts.push(`${t('admin.accounts.fingerprint.requestedModel')}: ${s.requested_model}`)
  if (s.predicted_display_name) parts.push(`${t('admin.accounts.fingerprint.predictedIdentity')}: ${s.predicted_display_name}`)
  if (confidenceText.value) parts.push(`${t('admin.accounts.fingerprint.confidence')}: ${confidenceText.value}`)
  return parts.join(' | ')
})

const containerToneClass = computed(() => {
  switch (verdictKey.value) {
    case 'matched':
      return 'border-emerald-200/80 bg-emerald-50/70 hover:border-emerald-300 hover:bg-emerald-50 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:hover:bg-emerald-950/50'
    case 'suspected_substitution':
      return 'border-rose-200 bg-rose-50/80 hover:border-rose-300 hover:bg-rose-50 dark:border-rose-800/70 dark:bg-rose-950/40 dark:hover:bg-rose-950/60'
    case 'suspicious_sequence':
    case 'inconclusive':
      return 'border-amber-200 bg-amber-50/70 hover:border-amber-300 hover:bg-amber-50 dark:border-amber-800/60 dark:bg-amber-950/30 dark:hover:bg-amber-950/50'
    case 'running':
      return 'border-blue-200 bg-blue-50/70 hover:border-blue-300 dark:border-blue-800/60 dark:bg-blue-950/30'
    case 'failed':
    case 'unscorable':
      return 'border-red-200 bg-red-50/70 hover:border-red-300 dark:border-red-800/60 dark:bg-red-950/30'
    case 'unlisted_reference':
      return 'border-slate-200 bg-slate-50/80 hover:border-slate-300 dark:border-slate-700 dark:bg-slate-800/60'
    default:
      return 'border-gray-200/90 bg-gray-50/70 hover:border-primary-300 hover:bg-white dark:border-dark-600 dark:bg-dark-700/50 dark:hover:border-primary-500/60'
  }
})

const dotClass = computed(() => {
  switch (verdictKey.value) {
    case 'matched':
      return 'bg-emerald-500'
    case 'suspected_substitution':
      return 'bg-rose-500'
    case 'suspicious_sequence':
    case 'inconclusive':
      return 'bg-amber-500'
    case 'running':
      return 'bg-blue-500'
    case 'failed':
    case 'unscorable':
      return 'bg-red-500'
    case 'unlisted_reference':
      return 'bg-slate-400'
    default:
      return 'bg-gray-300 dark:bg-gray-500'
  }
})

const labelToneClass = computed(() => {
  switch (verdictKey.value) {
    case 'matched':
      return 'text-emerald-700 dark:text-emerald-300'
    case 'suspected_substitution':
      return 'text-rose-700 dark:text-rose-300'
    case 'suspicious_sequence':
    case 'inconclusive':
      return 'text-amber-700 dark:text-amber-300'
    case 'running':
      return 'text-blue-700 dark:text-blue-300'
    case 'failed':
    case 'unscorable':
      return 'text-red-700 dark:text-red-300'
    case 'unlisted_reference':
      return 'text-slate-700 dark:text-slate-300'
    default:
      return 'text-gray-600 dark:text-gray-300'
  }
})
</script>
