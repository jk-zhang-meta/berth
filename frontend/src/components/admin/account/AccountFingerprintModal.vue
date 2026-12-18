<template>
  <BaseDialog
    :show="show"
    :title="t('admin.accounts.fingerprint.modalTitle')"
    width="wide"
    @close="handleClose"
  >
    <div v-if="account" class="space-y-5">
      <!-- Per-Account Header + Dubias Bank Status -->
      <div
        class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-gray-200/90 bg-gradient-to-r from-gray-50 to-white px-4 py-3 dark:border-dark-600 dark:from-dark-800 dark:to-dark-700/70"
      >
        <div class="flex min-w-0 items-center gap-3">
          <div
            class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-teal-500 to-emerald-600 text-white shadow-sm"
          >
            <Icon name="shield" size="md" :stroke-width="2" />
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-mono text-xs text-gray-400">#{{ account.id }}</span>
              <span class="truncate font-semibold text-gray-900 dark:text-white">{{ account.name }}</span>
              <span
                class="rounded-md bg-gray-200/80 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-gray-700 dark:bg-dark-600 dark:text-gray-200"
              >
                {{ account.platform }} · {{ account.type }}
              </span>
            </div>
            <p class="mt-0.5 text-xs text-gray-500 dark:text-gray-400">
              {{ t('admin.accounts.fingerprint.subtitle') }}
            </p>
          </div>
        </div>

        <div class="flex items-center gap-2">
          <div
            class="inline-flex items-center gap-1.5 rounded-xl border px-2.5 py-1 text-xs"
            :class="
              bank?.ready
                ? 'border-emerald-200/80 bg-emerald-50/70 text-emerald-700 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:text-emerald-300'
                : 'border-amber-200 bg-amber-50/70 text-amber-700 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-300'
            "
            :title="bank?.bank_built_at ? `Dubias bank ${bank.bank_built_at}` : bank?.last_error || ''"
          >
            <span
              class="h-1.5 w-1.5 rounded-full"
              :class="bank?.ready ? 'bg-emerald-500' : 'bg-amber-500'"
            />
            <span v-if="loadingBank">{{ t('admin.accounts.fingerprint.loadingBank') }}</span>
            <span v-else-if="bank?.ready">
              lm.ikale.io · {{ t('admin.accounts.fingerprint.bankModelsCount', { count: bank.model_count }) }}
            </span>
            <span v-else>{{ t('admin.accounts.fingerprint.bankNotReady') }}</span>
          </div>
          <button
            v-if="authStore.isAdmin"
            type="button"
            class="inline-flex items-center gap-1 rounded-xl border border-gray-200 bg-white px-2.5 py-1 text-xs font-medium text-gray-600 transition hover:bg-gray-50 disabled:opacity-50 dark:border-dark-600 dark:bg-dark-700 dark:text-gray-200 dark:hover:bg-dark-600"
            :disabled="refreshingBank || running"
            :title="t('admin.accounts.fingerprint.refreshBank')"
            @click="handleRefreshBank"
          >
            <Icon name="refresh" size="xs" :class="{ 'animate-spin': refreshingBank }" />
            <span class="hidden sm:inline">{{ t('admin.accounts.fingerprint.refreshBank') }}</span>
          </button>
        </div>
      </div>

      <!-- Model Selector & Run Action Bar -->
      <div class="grid grid-cols-1 items-end gap-3 rounded-2xl border border-gray-200/80 bg-white p-4 dark:border-dark-600 dark:bg-dark-800/60 md:grid-cols-[1fr_auto]">
        <div class="space-y-1.5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <label class="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">
              {{ t('admin.accounts.fingerprint.selectModel') }}
            </label>
            <span
              v-if="selectedModelId && bank?.ready"
              class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium"
              :class="
                selectedModelInBank
                  ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300'
                  : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
              "
            >
              <span
                class="h-1.5 w-1.5 rounded-full"
                :class="selectedModelInBank ? 'bg-emerald-500' : 'bg-slate-400'"
              />
              {{
                selectedModelInBank
                  ? t('admin.accounts.fingerprint.modelInBank', { identity: selectedModelMatchedIdentity })
                  : t('admin.accounts.fingerprint.modelNotInBank')
              }}
            </span>
          </div>
          <Select
            v-if="availableModels.length > 0"
            v-model="selectedModelId"
            :options="availableModels"
            :disabled="loadingModels || running"
            value-key="id"
            label-key="display_name"
            :placeholder="loadingModels ? t('common.loading') + '...' : t('admin.accounts.fingerprint.selectModel')"
          />
          <input
            v-else
            v-model="selectedModelId"
            type="text"
            class="input w-full text-sm"
            :disabled="running"
            :placeholder="t('admin.accounts.fingerprint.customModelPlaceholder')"
          />
        </div>

        <div class="flex items-center gap-2">
          <button
            v-if="!running"
            type="button"
            class="inline-flex h-10 items-center gap-2 rounded-xl bg-primary-600 px-4 text-sm font-semibold text-white shadow-sm transition hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
            :disabled="!selectedModelId || loadingModels"
            data-testid="start-fingerprint-btn"
            @click="startDetection"
          >
            <Icon name="play" size="sm" :stroke-width="2" />
            <span>{{ t('admin.accounts.fingerprint.startDetect') }}</span>
          </button>
          <button
            v-else
            type="button"
            class="inline-flex h-10 items-center gap-2 rounded-xl bg-rose-600 px-4 text-sm font-semibold text-white shadow-sm transition hover:bg-rose-700"
            data-testid="cancel-fingerprint-btn"
            @click="cancelDetection"
          >
            <Icon name="x" size="sm" :stroke-width="2" />
            <span>{{ t('admin.accounts.fingerprint.stopDetect') }}</span>
          </button>
        </div>
      </div>

      <!-- Error Alert -->
      <div
        v-if="runError"
        data-testid="run-error-alert"
        class="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-700 dark:border-rose-800/70 dark:bg-rose-950/40 dark:text-rose-300"
      >
        {{ runError }}
      </div>

      <!-- Live 3-Sample Progress Strip -->
      <div v-if="running || hasSampleActivity" class="space-y-2">
        <div class="flex items-center justify-between text-xs text-gray-500 dark:text-gray-400">
          <span class="font-semibold uppercase tracking-wide">
            {{ t('admin.accounts.fingerprint.sampleProgress') }}
          </span>
          <span v-if="analyzing" class="inline-flex items-center gap-1.5 font-medium text-primary-600 dark:text-primary-400">
            <Icon name="refresh" size="xs" class="animate-spin" />
            {{ t('admin.accounts.fingerprint.analyzing') }}
          </span>
        </div>
        <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <div
            v-for="sample in displayedSamples"
            :key="sample.index"
            class="rounded-xl border p-3 transition-colors"
            :class="sampleCardClass(sample.state)"
          >
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-semibold text-gray-800 dark:text-gray-100">
                {{ t('admin.accounts.fingerprint.sampleLabel', { index: sample.index + 1 }) }}
              </span>
              <span class="rounded-full px-2 py-0.5 text-[10px] font-semibold" :class="sampleBadgeClass(sample.state)">
                {{ sampleStateLabel(sample.state) }}
              </span>
            </div>
            <div class="mt-2 flex items-baseline justify-between font-mono text-xs text-gray-600 dark:text-gray-300">
              <span>{{ sample.parsed_numbers }} / {{ sample.expected_count }}</span>
              <span v-if="sample.first_byte_ms != null" class="text-[11px] text-gray-400">
                TTFT {{ sample.first_byte_ms }}ms
              </span>
              <span v-else-if="sample.duration_ms > 0" class="text-[11px] text-gray-400">
                {{ (sample.duration_ms / 1000).toFixed(1) }}s
              </span>
            </div>
            <p v-if="sample.error" class="mt-1 truncate text-[11px] text-rose-600 dark:text-rose-400" :title="sample.error">
              {{ sample.error }}
            </p>
          </div>
        </div>
      </div>

      <!-- Verdict Hero Card & Candidate Probability Breakdown -->
      <div
        v-if="inspectedRecord"
        class="space-y-4 rounded-2xl border p-4"
        :class="verdictCardClass(inspectedRecord)"
        data-testid="fingerprint-result-panel"
      >
        <div class="flex flex-wrap items-start justify-between gap-3">
          <div class="space-y-1">
            <div class="flex flex-wrap items-center gap-2">
              <span class="rounded-full px-2.5 py-1 text-xs font-bold" :class="verdictPillClass(inspectedRecord)">
                {{ verdictLabel(inspectedRecord) }}
              </span>
              <span class="font-mono text-xs text-gray-500 dark:text-gray-400">
                {{ formatDateTime(inspectedRecord.finished_at || inspectedRecord.created_at) }}
              </span>
              <span v-if="inspectedRecord.duration_ms > 0" class="font-mono text-xs text-gray-400">
                {{ (inspectedRecord.duration_ms / 1000).toFixed(1) }}s
              </span>
            </div>
            <p class="text-xs text-gray-600 dark:text-gray-300">
              {{ verdictDescription(inspectedRecord) }}
            </p>
          </div>

          <div v-if="inspectedRecord.confidence != null" class="text-right">
            <div class="font-mono text-2xl font-bold tracking-tight text-gray-900 dark:text-white">
              {{ formatPercent(inspectedRecord.confidence) }}
            </div>
            <div class="text-[11px] text-gray-500 dark:text-gray-400">
              {{ t('admin.accounts.fingerprint.closedSetConfidence') }}
            </div>
          </div>
        </div>

        <!-- 3-Identity Clarity Grid -->
        <div class="grid grid-cols-1 gap-2.5 rounded-xl bg-white/80 p-3 text-xs dark:bg-dark-900/50 sm:grid-cols-3">
          <div>
            <div class="text-[11px] text-gray-400">{{ t('admin.accounts.fingerprint.requestedModel') }}</div>
            <div class="mt-0.5 break-all font-mono font-semibold text-gray-900 dark:text-gray-100">
              {{ inspectedRecord.requested_model || '--' }}
            </div>
            <div
              v-if="inspectedRecord.upstream_model && inspectedRecord.upstream_model !== inspectedRecord.requested_model"
              class="mt-0.5 break-all font-mono text-[11px] text-gray-500 dark:text-gray-400"
            >
              {{ t('admin.accounts.fingerprint.mappedUpstream') }}: {{ inspectedRecord.upstream_model }}
            </div>
          </div>
          <div>
            <div class="text-[11px] text-gray-400">{{ t('admin.accounts.fingerprint.expectedIdentity') }}</div>
            <div class="mt-0.5 break-all font-mono font-semibold text-gray-900 dark:text-gray-100">
              {{ inspectedRecord.expected_identity || t('admin.accounts.fingerprint.notInBankShort') }}
            </div>
            <div v-if="inspectedRecord.requested_model_probability != null" class="mt-0.5 font-mono text-[11px] text-gray-500">
              P = {{ formatPercent(inspectedRecord.requested_model_probability) }}
              <span v-if="inspectedRecord.requested_model_rank != null"> (#{{ inspectedRecord.requested_model_rank }})</span>
            </div>
          </div>
          <div>
            <div class="text-[11px] text-gray-400">{{ t('admin.accounts.fingerprint.predictedIdentity') }}</div>
            <div class="mt-0.5 break-all font-mono font-semibold text-gray-900 dark:text-gray-100">
              {{ inspectedRecord.predicted_display_name || inspectedRecord.predicted_model || '--' }}
            </div>
            <div class="mt-0.5 text-[11px] text-gray-500 dark:text-gray-400">
              <span v-if="inspectedRecord.predicted_family_name">{{ inspectedRecord.predicted_family_name }} · </span>
              {{ t('admin.accounts.fingerprint.validSamples', { used: inspectedRecord.used_outputs, total: inspectedRecord.total_outputs }) }}
            </div>
          </div>
        </div>

        <!-- Contextual Alerts -->
        <div
          v-if="inspectedRecord.predicted_model === 'gpt-6-astra'"
          class="rounded-xl border border-sky-200/80 bg-sky-50/70 px-3 py-2 text-xs text-sky-800 dark:border-sky-800/60 dark:bg-sky-950/30 dark:text-sky-200"
        >
          {{ t('admin.accounts.fingerprint.astraSharedNote') }}
        </div>
        <div
          v-if="inspectedRecord.verdict_reason === 'matched_low_confidence'"
          class="rounded-xl border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-800 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-200"
        >
          {{ t('admin.accounts.fingerprint.lowConfidenceNote') }}
        </div>
        <div
          v-if="inspectedRecord.error_message && inspectedRecord.verdict === 'failed'"
          class="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 font-mono text-xs text-rose-700 dark:border-rose-800/60 dark:bg-rose-950/30 dark:text-rose-300"
        >
          {{ inspectedRecord.error_message }}
        </div>

        <!-- Ranked Probability Bars -->
        <div v-if="inspectedRecord.top_candidates && inspectedRecord.top_candidates.length > 0" class="space-y-2">
          <div class="flex items-center justify-between text-xs">
            <span class="font-semibold text-gray-700 dark:text-gray-200">
              {{ t('admin.accounts.fingerprint.candidateRanking') }}
            </span>
            <button
              v-if="inspectedRecord.top_candidates.length > 6"
              type="button"
              class="text-xs font-medium text-primary-600 hover:underline dark:text-primary-400"
              @click="showAllCandidates = !showAllCandidates"
            >
              {{ showAllCandidates ? t('admin.accounts.fingerprint.showLess') : t('admin.accounts.fingerprint.showMore', { count: inspectedRecord.top_candidates.length }) }}
            </button>
          </div>

          <ol class="space-y-1.5">
            <li
              v-for="(cand, idx) in visibleCandidates"
              :key="cand.model"
              class="grid grid-cols-[1.5rem_minmax(0,1.4fr)_minmax(0,1fr)_3.75rem] items-center gap-2 rounded-lg px-2 py-1 text-xs"
              :class="
                cand.model === inspectedRecord.expected_identity
                  ? 'bg-primary-50/80 ring-1 ring-primary-200/80 dark:bg-primary-950/30 dark:ring-primary-800/60'
                  : 'bg-white/60 dark:bg-dark-900/40'
              "
            >
              <span class="font-mono text-gray-400">{{ idx + 1 }}</span>
              <span class="min-w-0 truncate font-medium text-gray-900 dark:text-gray-100" :title="cand.display_name">
                {{ cand.display_name }}
                <span
                  v-if="cand.model === inspectedRecord.expected_identity"
                  class="ml-1 rounded bg-primary-100 px-1 py-0.5 text-[10px] font-semibold text-primary-700 dark:bg-primary-900/60 dark:text-primary-300"
                >
                  {{ t('admin.accounts.fingerprint.expectedTag') }}
                </span>
              </span>
              <div class="h-2 w-full overflow-hidden rounded-full bg-gray-200/80 dark:bg-dark-700">
                <div
                  class="h-full rounded-full transition-all duration-300"
                  :class="barFillClass(idx, cand.model === inspectedRecord.expected_identity, inspectedRecord.verdict)"
                  :style="{ width: `${Math.max(2, Math.round((cand.probability ?? 0) * 100))}%` }"
                />
              </div>
              <span class="text-right font-mono font-semibold text-gray-700 dark:text-gray-200">
                {{ cand.probability != null ? formatPercent(cand.probability) : '—' }}
              </span>
            </li>
          </ol>
        </div>

        <!-- Sequence Diagnostics & Honest Dubias Disclaimer -->
        <div class="space-y-1.5 border-t border-black/5 pt-2.5 text-[11px] text-gray-500 dark:border-white/10 dark:text-gray-400">
          <div class="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono">
            <span v-if="inspectedRecord.sequence">
              model_like={{ inspectedRecord.sequence.model_like ? 'true' : 'false' }}
              · autocorr={{ inspectedRecord.sequence.autocorrelation.toFixed(3) }}
              · small_step={{ (inspectedRecord.sequence.small_step_share * 100).toFixed(1) }}%
            </span>
            <span v-if="inspectedRecord.protocol">{{ inspectedRecord.protocol }}</span>
            <span v-if="inspectedRecord.prompt_profile">{{ inspectedRecord.prompt_profile }}</span>
            <span v-if="inspectedRecord.bank_built_at">bank={{ inspectedRecord.bank_built_at.slice(0, 10) }}</span>
          </div>
          <p class="leading-relaxed text-gray-500 dark:text-gray-400">
            {{ t('admin.accounts.fingerprint.disclaimer') }}
          </p>
        </div>
      </div>

      <!-- Empty State when account has never been tested -->
      <div
        v-else-if="!loadingHistory && !running"
        class="rounded-2xl border border-dashed border-gray-200 bg-gray-50/60 px-6 py-8 text-center dark:border-dark-600 dark:bg-dark-800/40"
      >
        <p class="text-sm font-medium text-gray-700 dark:text-gray-200">
          {{ t('admin.accounts.fingerprint.emptyTitle') }}
        </p>
        <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">
          {{ t('admin.accounts.fingerprint.emptyHint') }}
        </p>
      </div>

      <!-- Per-Account Detection History -->
      <div class="space-y-2.5">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h3 class="text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">
            {{ t('admin.accounts.fingerprint.historyTitle', { total: historyTotal }) }}
          </h3>
          <div class="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-xs dark:border-dark-600 dark:bg-dark-800">
            <button
              type="button"
              data-testid="filter-all-models-btn"
              class="rounded-md px-2.5 py-1 font-medium transition"
              :class="
                historyFilterMode === 'all'
                  ? 'bg-white text-gray-900 shadow-sm dark:bg-dark-600 dark:text-white'
                  : 'text-gray-500 hover:text-gray-800 dark:text-gray-400'
              "
              @click="setHistoryFilter('all')"
            >
              {{ t('admin.accounts.fingerprint.filterAllModels') }}
            </button>
            <button
              type="button"
              data-testid="filter-current-model-btn"
              class="rounded-md px-2.5 py-1 font-medium transition"
              :disabled="!selectedModelId"
              :class="
                historyFilterMode === 'current_model'
                  ? 'bg-white text-gray-900 shadow-sm dark:bg-dark-600 dark:text-white'
                  : 'text-gray-500 hover:text-gray-800 disabled:opacity-40 dark:text-gray-400'
              "
              @click="setHistoryFilter('current_model')"
            >
              {{ t('admin.accounts.fingerprint.filterCurrentModel') }}
            </button>
          </div>
        </div>

        <div v-if="loadingHistory" class="py-4 text-center text-xs text-gray-400">
          {{ t('common.loading') }}...
        </div>
        <div v-else-if="history.length === 0" class="rounded-xl border border-gray-100 bg-gray-50/50 py-4 text-center text-xs text-gray-400 dark:border-dark-700 dark:bg-dark-800/30">
          {{ t('admin.accounts.fingerprint.noHistory') }}
        </div>
        <ul v-else class="max-h-56 space-y-1.5 overflow-y-auto pr-1">
          <li
            v-for="item in history"
            :key="item.id"
            class="flex items-center justify-between gap-3 rounded-xl border px-3 py-2 text-xs transition cursor-pointer"
            :class="
              inspectedRecord?.id === item.id
                ? 'border-primary-300 bg-primary-50/60 dark:border-primary-700 dark:bg-primary-950/30'
                : 'border-gray-200/80 bg-white hover:border-gray-300 dark:border-dark-600 dark:bg-dark-800/50 dark:hover:border-dark-500'
            "
            @click="selectHistoryRecord(item)"
          >
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-2">
                <span class="rounded-full px-2 py-0.5 text-[10px] font-semibold" :class="verdictPillClass(item)">
                  {{ verdictLabel(item) }}
                </span>
                <span class="truncate font-mono font-medium text-gray-900 dark:text-gray-100">
                  {{ item.requested_model }}
                </span>
                <span v-if="item.predicted_display_name" class="truncate text-gray-500 dark:text-gray-400">
                  → {{ item.predicted_display_name }}
                </span>
              </div>
              <div class="mt-0.5 flex items-center gap-2 text-[11px] text-gray-400">
                <span>{{ formatDateTime(item.finished_at || item.created_at) }}</span>
                <span v-if="item.confidence != null" class="font-mono">{{ formatPercent(item.confidence) }}</span>
                <span class="font-mono">{{ item.used_outputs }}/{{ item.total_outputs }}</span>
              </div>
            </div>
            <button
              type="button"
              class="rounded-lg p-1.5 text-gray-400 transition hover:bg-rose-50 hover:text-rose-600 disabled:cursor-not-allowed disabled:opacity-30 dark:hover:bg-rose-950/40 dark:hover:text-rose-400"
              :disabled="item.status === 'running'"
              :title="item.status === 'running' ? t('admin.accounts.fingerprint.cannotDeleteRunning') : t('common.delete')"
              data-testid="delete-fp-record-btn"
              @click.stop="item.status !== 'running' && handleDeleteRecord(item.id)"
            >
              <Icon name="trash" size="xs" />
            </button>
          </li>
        </ul>
      </div>
    </div>

    <template #footer>
      <div class="flex items-center justify-between gap-3">
        <a
          href="https://lm.ikale.io/#/"
          target="_blank"
          rel="noopener noreferrer"
          class="text-xs text-gray-400 underline-offset-4 hover:text-gray-600 hover:underline dark:hover:text-gray-300"
        >
          Powered by Dubias (lm.ikale.io)
        </a>
        <button
          type="button"
          class="rounded-xl bg-gray-100 px-4 py-2 text-sm font-medium text-gray-700 transition hover:bg-gray-200 dark:bg-dark-600 dark:text-gray-200 dark:hover:bg-dark-500"
          @click="handleClose"
        >
          {{ t('common.close') }}
        </button>
      </div>
    </template>
  </BaseDialog>
</template>

<script setup lang="ts">
import { computed, ref, watch, onUnmounted } from 'vue'
import { useI18n } from 'vue-i18n'
import BaseDialog from '@/components/common/BaseDialog.vue'
import Select from '@/components/common/Select.vue'
import { Icon } from '@/components/icons'
import { useAuthStore } from '@/stores/auth'
import { useAppStore } from '@/stores/app'
import { useAccountFingerprint } from '@/composables/useAccountFingerprint'
import { formatDateTime } from '@/utils/format'
import type { Account, AccountFingerprintRecord, AccountFingerprintSummary, FingerprintSample } from '@/types'

const props = defineProps<{
  show: boolean
  account: Account | null
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'updated', payload: { accountId: number; summary: AccountFingerprintSummary | null }): void
}>()

const { t } = useI18n()
const authStore = useAuthStore()
const appStore = useAppStore()

const showAllCandidates = ref(false)

const {
  bank,
  loadingBank,
  refreshingBank,
  availableModels,
  loadingModels,
  selectedModelId,
  selectedModelMatchedIdentity,
  selectedModelInBank,
  history,
  historyTotal,
  loadingHistory,
  historyFilterMode,
  inspectedRecord,
  running,
  analyzing,
  liveSamples,
  runError,
  refreshBank,
  openForAccount,
  setHistoryFilter,
  startDetection,
  cancelDetection,
  deleteRecord,
  resetForClose
} = useAccountFingerprint(
  (accountId, summary) => {
    emit('updated', { accountId, summary })
  },
  {
    streamInterruptedMessage: () => t('admin.accounts.fingerprint.streamInterrupted')
  }
)

watch(
  [() => props.show, () => props.account?.id],
  ([visible, accountId], [wasVisible, prevAccountId]) => {
    if (visible && props.account) {
      if (!wasVisible || accountId !== prevAccountId) {
        showAllCandidates.value = false
        void openForAccount(props.account)
      }
    } else if (!visible && wasVisible) {
      resetForClose()
    }
  },
  { immediate: true }
)

onUnmounted(() => {
  resetForClose()
})

const displayedSamples = computed<FingerprintSample[]>(() => {
  if (running.value) return liveSamples.value
  if (inspectedRecord.value?.samples?.length) return inspectedRecord.value.samples
  return liveSamples.value
})

const hasSampleActivity = computed(() =>
  displayedSamples.value.some((s) => s.state !== 'queued' || s.parsed_numbers > 0)
)

const visibleCandidates = computed(() => {
  const list = inspectedRecord.value?.top_candidates ?? []
  return showAllCandidates.value ? list : list.slice(0, 6)
})

function handleClose() {
  resetForClose()
  emit('close')
}

function selectHistoryRecord(item: AccountFingerprintRecord) {
  inspectedRecord.value = item
  showAllCandidates.value = false
}

async function handleRefreshBank() {
  try {
    await refreshBank()
    appStore.showSuccess(t('admin.accounts.fingerprint.bankRefreshed'))
  } catch (err: any) {
    appStore.showError(err?.message || t('admin.accounts.fingerprint.bankRefreshFailed'))
  }
}

async function handleDeleteRecord(testId: number) {
  try {
    await deleteRecord(testId)
    appStore.showSuccess(t('admin.accounts.fingerprint.recordDeleted'))
  } catch (err: any) {
    appStore.showError(err?.message || t('common.error'))
  }
}

function formatPercent(val: number): string {
  return `${(Math.min(1, Math.max(0, val)) * 100).toFixed(1)}%`
}

function sampleStateLabel(state: FingerprintSample['state']): string {
  switch (state) {
    case 'running':
      return t('admin.accounts.fingerprint.sampleStates.running')
    case 'complete':
      return t('admin.accounts.fingerprint.sampleStates.complete')
    case 'truncated':
      return t('admin.accounts.fingerprint.sampleStates.truncated')
    case 'failed':
      return t('admin.accounts.fingerprint.sampleStates.failed')
    case 'cancelled':
      return t('admin.accounts.fingerprint.sampleStates.cancelled')
    default:
      return t('admin.accounts.fingerprint.sampleStates.queued')
  }
}

function sampleCardClass(state: FingerprintSample['state']): string {
  switch (state) {
    case 'complete':
      return 'border-emerald-200/80 bg-emerald-50/40 dark:border-emerald-800/50 dark:bg-emerald-950/20'
    case 'running':
      return 'border-blue-300 bg-blue-50/50 dark:border-blue-700 dark:bg-blue-950/30'
    case 'truncated':
      return 'border-amber-200 bg-amber-50/40 dark:border-amber-800/50 dark:bg-amber-950/20'
    case 'failed':
      return 'border-rose-200 bg-rose-50/40 dark:border-rose-800/50 dark:bg-rose-950/20'
    default:
      return 'border-gray-200/80 bg-gray-50/40 dark:border-dark-600 dark:bg-dark-800/40'
  }
}

function sampleBadgeClass(state: FingerprintSample['state']): string {
  switch (state) {
    case 'complete':
      return 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/60 dark:text-emerald-300'
    case 'running':
      return 'bg-blue-100 text-blue-700 dark:bg-blue-900/60 dark:text-blue-300'
    case 'truncated':
      return 'bg-amber-100 text-amber-700 dark:bg-amber-900/60 dark:text-amber-300'
    case 'failed':
      return 'bg-rose-100 text-rose-700 dark:bg-rose-900/60 dark:text-rose-300'
    default:
      return 'bg-gray-200/80 text-gray-600 dark:bg-dark-600 dark:text-gray-300'
  }
}

function verdictLabel(rec: AccountFingerprintRecord): string {
  if (rec.status === 'running') return t('admin.accounts.fingerprint.verdicts.running')
  switch (rec.verdict) {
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
    case 'cancelled':
      return t('admin.accounts.fingerprint.verdicts.cancelled')
    default:
      return t('admin.accounts.fingerprint.verdicts.failed')
  }
}

function verdictDescription(rec: AccountFingerprintRecord): string {
  if (rec.status === 'running') {
    return t('admin.accounts.fingerprint.descriptions.running')
  }
  switch (rec.verdict) {
    case 'matched':
      return t('admin.accounts.fingerprint.descriptions.matched')
    case 'suspected_substitution':
      return t('admin.accounts.fingerprint.descriptions.suspectedSubstitution', {
        predicted: rec.predicted_display_name || rec.predicted_model
      })
    case 'suspicious_sequence':
      return t('admin.accounts.fingerprint.descriptions.suspiciousSequence')
    case 'inconclusive':
      return t('admin.accounts.fingerprint.descriptions.inconclusive')
    case 'unlisted_reference':
      return t('admin.accounts.fingerprint.descriptions.unlistedReference')
    case 'unscorable':
      return t('admin.accounts.fingerprint.descriptions.unscorable')
    case 'cancelled':
      return t('admin.accounts.fingerprint.descriptions.cancelled')
    default:
      return t('admin.accounts.fingerprint.descriptions.failed')
  }
}

function verdictCardClass(rec: AccountFingerprintRecord): string {
  if (rec.status === 'running') {
    return 'border-blue-200 bg-blue-50/40 dark:border-blue-800/60 dark:bg-blue-950/20'
  }
  switch (rec.verdict) {
    case 'matched':
      return 'border-emerald-200/90 bg-emerald-50/40 dark:border-emerald-800/60 dark:bg-emerald-950/20'
    case 'suspected_substitution':
      return 'border-rose-200 bg-rose-50/50 dark:border-rose-800/70 dark:bg-rose-950/25'
    case 'suspicious_sequence':
    case 'inconclusive':
      return 'border-amber-200 bg-amber-50/40 dark:border-amber-800/60 dark:bg-amber-950/20'
    case 'unlisted_reference':
      return 'border-slate-200 bg-slate-50/60 dark:border-slate-700 dark:bg-slate-900/40'
    default:
      return 'border-red-200 bg-red-50/40 dark:border-red-800/60 dark:bg-red-950/20'
  }
}

function verdictPillClass(rec: AccountFingerprintRecord): string {
  if (rec.status === 'running') {
    return 'bg-blue-100 text-blue-800 dark:bg-blue-900/70 dark:text-blue-200'
  }
  switch (rec.verdict) {
    case 'matched':
      return 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/70 dark:text-emerald-200'
    case 'suspected_substitution':
      return 'bg-rose-100 text-rose-800 dark:bg-rose-900/70 dark:text-rose-200'
    case 'suspicious_sequence':
    case 'inconclusive':
      return 'bg-amber-100 text-amber-800 dark:bg-amber-900/70 dark:text-amber-200'
    case 'unlisted_reference':
      return 'bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200'
    default:
      return 'bg-red-100 text-red-800 dark:bg-red-900/70 dark:text-red-200'
  }
}

function barFillClass(idx: number, isExpected: boolean, verdict: AccountFingerprintRecord['verdict']): string {
  if (idx === 0 && verdict === 'suspected_substitution') return 'bg-rose-500'
  if (isExpected) return 'bg-emerald-500'
  if (idx === 0) return 'bg-primary-500'
  return 'bg-gray-400 dark:bg-gray-500'
}
</script>
