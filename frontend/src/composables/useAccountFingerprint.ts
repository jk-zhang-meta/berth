import { computed, ref, watch } from 'vue'
import { adminAPI } from '@/api/admin'
import type {
  Account,
  AccountFingerprintRecord,
  AccountFingerprintSummary,
  ClaudeModel,
  FingerprintBankStatus,
  FingerprintSample
} from '@/types'

const NON_TEXT_MODEL_PATTERNS = [
  '-image',
  'dall-e',
  'gpt-image-',
  'grok-imagine',
  'tts',
  'whisper',
  'transcribe',
  'embedding',
  'moderation',
  'realtime',
  'audio-preview',
  'sora',
  'veo'
]

export function isFingerprintTextModel(modelId: string): boolean {
  const lower = modelId.trim().toLowerCase()
  if (!lower) return false
  return !NON_TEXT_MODEL_PATTERNS.some((p) => lower.includes(p))
}

const CLAUDE_DASH_VERSION_RE = /^(claude-(?:[a-z]+-)?\d+)-(\d{1,2})((?:[-:].*)?)$/
const TRAILING_DATE8_RE = /[-@](?:20\d{6}|20\d{2}-\d{2}-\d{2})$/
const TRAILING_DATE4_RE = /-(\d{4})$/
const DATE_SUFFIX_RE = /^(?:\d{4}|20\d{6}|20\d{2}-\d{2}-\d{2})$/
const VARIANT_SUFFIXES = [':thinking', '-thinking', ':high', ':medium', ':low']

function stripVendorAndBedrock(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^(?:us|eu|ap|global|au|ca|jp)\.(?:anthropic|amazon|meta|deepseek)\./, '')
    .replace(
      /^(?:models|anthropic|openai|google|x-ai|xai|deepseek|z-ai|zhipu|qwen|alibaba|moonshotai|kimi|minimax|xiaomi|stepfun|tencent|bytedance|meta)\//,
      ''
    )
    .replace(/-v\d+(?::\d+)?$/, '')
}

function normalizeCandidateForBankLookup(raw: string): string[] {
  const lower = raw.trim().toLowerCase()
  const out = new Set<string>()
  if (!lower) return []

  const add = (val: string) => {
    const trimmed = val.trim()
    if (!trimmed) return
    out.add(trimmed)
    if (trimmed === 'gpt-6.1-sol') out.add('gpt-6-astra')
  }
  const addClaudeDotted = (val: string) => {
    const dotted = val.replace(CLAUDE_DASH_VERSION_RE, '$1.$2$3')
    if (dotted !== val) {
      add(dotted)
      add(dotted.replace(TRAILING_DATE8_RE, ''))
    }
  }

  add(lower)
  const stripped = stripVendorAndBedrock(lower)
  add(stripped)
  addClaudeDotted(stripped)

  const noDate8 = stripped.replace(TRAILING_DATE8_RE, '')
  add(noDate8)
  addClaudeDotted(noDate8)

  for (const base of [stripped, noDate8]) {
    for (const suffix of VARIANT_SUFFIXES) {
      if (base.endsWith(suffix)) {
        const trimmed = base.slice(0, -suffix.length)
        add(trimmed)
        addClaudeDotted(trimmed)
        const trimmedNoDate8 = trimmed.replace(TRAILING_DATE8_RE, '')
        add(trimmedNoDate8)
        addClaudeDotted(trimmedNoDate8)
      }
    }
  }

  return Array.from(out)
}

export function matchModelInBank(modelId: string, bank: FingerprintBankStatus | null): string | null {
  if (!bank?.models?.length || !modelId.trim()) return null
  const ids = new Set(bank.models.map((m) => m.id))
  for (const cand of normalizeCandidateForBankLookup(modelId)) {
    if (ids.has(cand)) return cand
  }
  // Conservative 4-digit MMDD suffix strip fallback (only if unique/unambiguous, matching backend)
  const base = stripVendorAndBedrock(modelId)
  const stripped4 = base.replace(TRAILING_DATE4_RE, '')
  if (stripped4 !== base) {
    const candidates4 = [
      stripped4,
      stripped4.replace(CLAUDE_DASH_VERSION_RE, '$1.$2$3'),
      ...(stripped4 === 'gpt-6.1-sol' ? ['gpt-6-astra'] : [])
    ]
    for (const cand of candidates4) {
      if (ids.has(cand)) return cand
    }
    const prefix = `${stripped4}-`
    let siblingCount = 0
    for (const id of ids) {
      if (id.startsWith(prefix) && DATE_SUFFIX_RE.test(id.slice(prefix.length))) {
        siblingCount += 1
      }
    }
    if (siblingCount > 1) return null
  }
  return null
}

export function summaryFromRecord(rec: AccountFingerprintRecord | null): AccountFingerprintSummary | null {
  if (!rec || rec.status === 'cancelled') return null
  return {
    id: rec.id,
    status: rec.status,
    requested_model: rec.requested_model,
    upstream_model: rec.upstream_model,
    expected_identity: rec.expected_identity,
    predicted_model: rec.predicted_model,
    predicted_display_name: rec.predicted_display_name,
    predicted_family: rec.predicted_family,
    verdict: rec.verdict,
    verdict_reason: rec.verdict_reason,
    confidence: rec.confidence,
    model_in_bank: rec.model_in_bank,
    used_outputs: rec.used_outputs,
    total_outputs: rec.total_outputs,
    duration_ms: rec.duration_ms,
    created_at: rec.created_at,
    updated_at: rec.updated_at,
    finished_at: rec.finished_at ?? null
  }
}

function createInitialSamples(): FingerprintSample[] {
  return [0, 1, 2].map((index) => ({
    index,
    state: 'queued',
    parsed_numbers: 0,
    expected_count: 312,
    minimum_numbers: 172,
    accepted: false,
    raw_out_of_range_count: 0,
    duration_ms: 0
  }))
}

export interface UseAccountFingerprintOptions {
  streamInterruptedMessage?: () => string
}

export function useAccountFingerprint(
  onLatestChanged?: (accountId: number, summary: AccountFingerprintSummary | null) => void,
  options?: UseAccountFingerprintOptions
) {
  const bank = ref<FingerprintBankStatus | null>(null)
  const loadingBank = ref(false)
  const refreshingBank = ref(false)

  const activeAccountId = ref<number | null>(null)
  const availableModels = ref<ClaudeModel[]>([])
  const loadingModels = ref(false)
  const selectedModelId = ref('')

  const history = ref<AccountFingerprintRecord[]>([])
  const historyTotal = ref(0)
  const loadingHistory = ref(false)
  const historyFilterMode = ref<'all' | 'current_model'>('all')
  const inspectedRecord = ref<AccountFingerprintRecord | null>(null)

  const running = ref(false)
  const analyzing = ref(false)
  const liveSamples = ref<FingerprintSample[]>(createInitialSamples())
  const runError = ref('')

  // Monotonic session epoch guarantees events from account A can never update account B.
  // Monotonic summaryMutationSeq guarantees delayed same-account delete follow-ups never overwrite a newer SSE summary.
  // sseCompletedDuringLoad + deletedIdsDuringLoad reconcile delayed history loads with ALL concurrent SSE
  // completions/deletes, preserving terminal SSE records over stale matching rows and accurate totals.
  let sessionEpoch = 0
  let summaryMutationSeq = 0
  let historyRequestSeq = 0
  const sseCompletedDuringLoad = new Map<number, AccountFingerprintRecord>()
  const deletedIdsDuringLoad = new Set<number>()
  let streamAbortController: AbortController | null = null
  let historyAbortController: AbortController | null = null

  const selectedModelMatchedIdentity = computed(() => matchModelInBank(selectedModelId.value, bank.value))
  const selectedModelInBank = computed(() => Boolean(selectedModelMatchedIdentity.value))

  function markUnfinishedSamplesCancelled() {
    liveSamples.value = liveSamples.value.map((sample) =>
      sample.state === 'queued' || sample.state === 'running'
        ? { ...sample, state: 'cancelled' }
        : sample
    )
  }

  function abortInFlight() {
    if (streamAbortController) {
      streamAbortController.abort()
      streamAbortController = null
    }
    if (historyAbortController) {
      historyAbortController.abort()
      historyAbortController = null
    }
    running.value = false
    analyzing.value = false
  }

  function resetForClose() {
    sessionEpoch += 1
    summaryMutationSeq += 1
    historyRequestSeq += 1
    sseCompletedDuringLoad.clear()
    deletedIdsDuringLoad.clear()
    abortInFlight()
    loadingHistory.value = false
    activeAccountId.value = null
    runError.value = ''
  }

  async function loadBank(ensureLoaded = true) {
    loadingBank.value = true
    try {
      bank.value = await adminAPI.accountFingerprint.getBankStatus(ensureLoaded)
    } catch (err) {
      bank.value = {
        ready: false,
        sdk_version: 'v0.3.0',
        model_count: 0,
        last_error: err instanceof Error ? err.message : 'Failed to load reference bank'
      }
    } finally {
      loadingBank.value = false
    }
  }

  async function refreshBank() {
    refreshingBank.value = true
    try {
      bank.value = await adminAPI.accountFingerprint.refreshBank()
    } finally {
      refreshingBank.value = false
    }
  }

  function recordMatchesActiveFilter(rec: AccountFingerprintRecord, accountId: number): boolean {
    if (rec.account_id !== accountId) return false
    if (historyFilterMode.value === 'all') return true
    return !selectedModelId.value || rec.requested_model === selectedModelId.value
  }

  async function loadHistory(accountId: number, epoch: number, resetBeforeLoad = false) {
    if (historyAbortController) {
      historyAbortController.abort()
    }
    const controller = new AbortController()
    historyAbortController = controller
    const myRequestSeq = ++historyRequestSeq
    sseCompletedDuringLoad.clear()
    deletedIdsDuringLoad.clear()
    if (resetBeforeLoad) {
      history.value = []
      historyTotal.value = 0
      inspectedRecord.value = null
      // Never clobber active live sampling progress when user switches history filters mid-run.
      if (!running.value) {
        liveSamples.value = createInitialSamples()
      }
    }
    loadingHistory.value = true
    try {
      const modelFilter = historyFilterMode.value === 'current_model' ? selectedModelId.value : undefined
      const resp = await adminAPI.accountFingerprint.listByAccount(
        accountId,
        { page: 1, page_size: 20, model_id: modelFilter || undefined },
        controller.signal
      )
      if (
        epoch !== sessionEpoch ||
        activeAccountId.value !== accountId ||
        myRequestSeq !== historyRequestSeq
      ) {
        return
      }
      const rawItems = (resp.items || []).filter((item) => !deletedIdsDuringLoad.has(item.id))
      const removedFromResp = (resp.items || []).length - rawItems.length

      // Give terminal SSE completions strict precedence over stale matching rows (e.g. status='running')
      // from the delayed response, and prepend any unseen SSE completions newest-first.
      const seenIds = new Set<number>()
      const replacedItems = rawItems.map((item) => {
        seenIds.add(item.id)
        const sseRec = sseCompletedDuringLoad.get(item.id)
        if (sseRec && !deletedIdsDuringLoad.has(sseRec.id)) {
          return sseRec
        }
        return item
      })

      const extraSSE: AccountFingerprintRecord[] = []
      for (const sseRec of Array.from(sseCompletedDuringLoad.values()).reverse()) {
        if (
          !deletedIdsDuringLoad.has(sseRec.id) &&
          !seenIds.has(sseRec.id) &&
          recordMatchesActiveFilter(sseRec, accountId)
        ) {
          extraSSE.push(sseRec)
          seenIds.add(sseRec.id)
        }
      }

      const mergedItems = [...extraSSE, ...replacedItems]
      const mergedTotal = Math.max(0, (resp.total || 0) - removedFromResp) + extraSSE.length

      history.value = mergedItems
      historyTotal.value = Math.max(mergedTotal, mergedItems.length)

      const currentInspectedId = inspectedRecord.value?.id
      if (currentInspectedId != null && sseCompletedDuringLoad.has(currentInspectedId) && !deletedIdsDuringLoad.has(currentInspectedId)) {
        inspectedRecord.value = sseCompletedDuringLoad.get(currentInspectedId)!
      } else {
        const refreshed =
          inspectedRecord.value && inspectedRecord.value.account_id === accountId
            ? mergedItems.find((item) => item.id === inspectedRecord.value?.id)
            : undefined
        inspectedRecord.value = refreshed ?? mergedItems[0] ?? null
      }
    } catch (err: any) {
      if (err?.name === 'AbortError' || err?.code === 'ERR_CANCELED') return
      if (epoch !== sessionEpoch || myRequestSeq !== historyRequestSeq) return
      runError.value = err?.message || 'Failed to load detection history'
    } finally {
      if (epoch === sessionEpoch && historyAbortController === controller) {
        historyAbortController = null
        loadingHistory.value = false
      }
    }
  }

  async function openForAccount(account: Account) {
    sessionEpoch += 1
    summaryMutationSeq += 1
    historyRequestSeq += 1
    sseCompletedDuringLoad.clear()
    deletedIdsDuringLoad.clear()
    const epoch = sessionEpoch
    abortInFlight()

    activeAccountId.value = account.id
    availableModels.value = []
    selectedModelId.value = account.latest_fingerprint?.requested_model || ''
    history.value = []
    historyTotal.value = 0
    historyFilterMode.value = 'all'
    inspectedRecord.value = null
    liveSamples.value = createInitialSamples()
    runError.value = ''

    const bankPromise = bank.value?.ready ? Promise.resolve() : loadBank(true)
    loadingModels.value = true
    const modelsPromise = adminAPI.accounts
      .getAvailableModels(account.id)
      .then((models: ClaudeModel[]) => {
        if (epoch !== sessionEpoch || activeAccountId.value !== account.id) return
        const filtered = (models || []).filter((m: ClaudeModel) => isFingerprintTextModel(m.id))
        availableModels.value = filtered
      })
      .catch(() => {
        if (epoch !== sessionEpoch) return
        availableModels.value = []
      })
      .finally(() => {
        if (epoch === sessionEpoch) loadingModels.value = false
      })

    const historyPromise = loadHistory(account.id, epoch)
    await Promise.all([bankPromise, modelsPromise, historyPromise])

    if (epoch !== sessionEpoch || activeAccountId.value !== account.id) return
    // Choose a sensible default model if none was selected or if previous isn't in this account's list.
    if (availableModels.value.length > 0) {
      const hasSelected = availableModels.value.some((m) => m.id === selectedModelId.value)
      if (!hasSelected) {
        const preferredInBank = availableModels.value.find((m) => matchModelInBank(m.id, bank.value))
        selectedModelId.value = preferredInBank ? preferredInBank.id : availableModels.value[0].id
      }
    }
  }

  watch(selectedModelId, (nextModel, prevModel) => {
    if (nextModel === prevModel) return
    if (activeAccountId.value == null) return
    if (historyFilterMode.value === 'current_model') {
      void loadHistory(activeAccountId.value, sessionEpoch, true)
    }
  })

  async function setHistoryFilter(mode: 'all' | 'current_model') {
    historyFilterMode.value = mode
    if (activeAccountId.value != null) {
      await loadHistory(activeAccountId.value, sessionEpoch, true)
    }
  }

  async function reconcileServerStateAfterInterrupt(accountId: number, epoch: number, errorMessage: string) {
    const seq = ++summaryMutationSeq
    await loadHistory(accountId, epoch)
    if (epoch !== sessionEpoch || activeAccountId.value !== accountId) return
    runError.value = errorMessage
    try {
      const latestResp = await adminAPI.accountFingerprint.listByAccount(accountId, {
        page: 1,
        page_size: 1,
        exclude_cancelled: '1'
      })
      if (epoch !== sessionEpoch || activeAccountId.value !== accountId || seq !== summaryMutationSeq) return
      const nextLatest = (latestResp.items || []).find((item) => item.status !== 'cancelled') ?? null
      onLatestChanged?.(accountId, summaryFromRecord(nextLatest))
    } catch {
      // keep existing summary on transient reconcile error
    }
  }

  async function startDetection() {
    const accountId = activeAccountId.value
    if (accountId == null || running.value) return
    const epoch = sessionEpoch

    running.value = true
    analyzing.value = false
    runError.value = ''
    liveSamples.value = createInitialSamples()

    const controller = new AbortController()
    streamAbortController = controller
    const idempotencyKey = `${accountId}-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
    let sawTerminalEvent = false

    try {
      await adminAPI.accountFingerprint.runAccountFingerprintStream(
        accountId,
        {
          model_id: selectedModelId.value || undefined,
          idempotency_key: idempotencyKey
        },
        (event) => {
          if (epoch !== sessionEpoch || activeAccountId.value !== accountId) return
          if ((event.type === 'sample_started' || event.type === 'sample_completed') && event.sample) {
            const next = [...liveSamples.value]
            const idx = event.sample.index
            if (idx >= 0 && idx < next.length) {
              next[idx] = event.sample
              liveSamples.value = next
            }
          } else if (event.type === 'analyzing') {
            analyzing.value = true
          } else if (event.type === 'completed' || event.type === 'failed') {
            sawTerminalEvent = true
            analyzing.value = false
            if (event.record) {
              // Preserve insertion order so latest completion stays last (prepended first on merge).
              sseCompletedDuringLoad.delete(event.record.id)
              sseCompletedDuringLoad.set(event.record.id, event.record)
              deletedIdsDuringLoad.delete(event.record.id)
              inspectedRecord.value = event.record
              if (event.record.samples?.length) {
                liveSamples.value = event.record.samples
              }
              if (recordMatchesActiveFilter(event.record, accountId)) {
                const existed = history.value.some((item) => item.id === event.record!.id)
                const withoutDup = history.value.filter((item) => item.id !== event.record!.id)
                history.value = [event.record, ...withoutDup]
                if (!existed) {
                  historyTotal.value += 1
                }
              }
              summaryMutationSeq += 1
              onLatestChanged?.(accountId, summaryFromRecord(event.record))
            }
            if (event.type === 'failed' && event.message) {
              runError.value = event.message
            }
          } else if (event.type === 'cancelled') {
            sawTerminalEvent = true
            analyzing.value = false
            runError.value = ''
            markUnfinishedSamplesCancelled()
            if (event.record) {
              sseCompletedDuringLoad.delete(event.record.id)
              sseCompletedDuringLoad.set(event.record.id, event.record)
              deletedIdsDuringLoad.delete(event.record.id)
              inspectedRecord.value = event.record
              if (event.record.samples?.length) {
                liveSamples.value = event.record.samples
              }
              if (recordMatchesActiveFilter(event.record, accountId)) {
                const existed = history.value.some((item) => item.id === event.record!.id)
                const withoutDup = history.value.filter((item) => item.id !== event.record!.id)
                history.value = [event.record, ...withoutDup]
                if (!existed) {
                  historyTotal.value += 1
                }
              }
            }
          }
        },
        controller.signal
      )

      if (
        epoch === sessionEpoch &&
        activeAccountId.value === accountId &&
        !controller.signal.aborted &&
        !sawTerminalEvent
      ) {
        const interruptedMsg =
          options?.streamInterruptedMessage?.() ||
          'Detection stream ended unexpectedly before a final result; history has been refreshed.'
        await reconcileServerStateAfterInterrupt(accountId, epoch, interruptedMsg)
      }
    } catch (err: any) {
      if (epoch !== sessionEpoch) return
      if (err?.name !== 'AbortError') {
        const msg = err?.message || 'Detection failed'
        runError.value = msg
        if (!sawTerminalEvent) {
          await reconcileServerStateAfterInterrupt(accountId, epoch, msg)
        }
      }
    } finally {
      if (epoch === sessionEpoch) {
        if (streamAbortController === controller) {
          streamAbortController = null
        }
        running.value = false
        analyzing.value = false
      }
    }
  }

  function cancelDetection() {
    const accountId = activeAccountId.value
    const epoch = sessionEpoch
    const wasRunning = running.value || streamAbortController != null
    if (streamAbortController) {
      streamAbortController.abort()
      streamAbortController = null
    }
    if (wasRunning) {
      markUnfinishedSamplesCancelled()
    }
    running.value = false
    analyzing.value = false
    runError.value = ''
    if (wasRunning && accountId != null) {
      void loadHistory(accountId, epoch)
    }
  }

  async function deleteRecord(testId: number) {
    const accountId = activeAccountId.value
    if (accountId == null) return
    const epoch = sessionEpoch
    await adminAPI.accountFingerprint.deleteByAccount(accountId, testId)
    if (epoch !== sessionEpoch || activeAccountId.value !== accountId) return
    deletedIdsDuringLoad.add(testId)
    sseCompletedDuringLoad.delete(testId)
    history.value = history.value.filter((item) => item.id !== testId)
    historyTotal.value = Math.max(0, historyTotal.value - 1)
    if (inspectedRecord.value?.id === testId) {
      inspectedRecord.value = history.value[0] ?? null
    }
    const seq = ++summaryMutationSeq
    // Re-sync the account's latest non-cancelled summary from remaining history (all models).
    try {
      const latestResp = await adminAPI.accountFingerprint.listByAccount(accountId, {
        page: 1,
        page_size: 1,
        exclude_cancelled: '1'
      })
      if (epoch !== sessionEpoch || activeAccountId.value !== accountId || seq !== summaryMutationSeq) return
      const nextLatest = (latestResp.items || []).find((item) => item.status !== 'cancelled') ?? null
      onLatestChanged?.(accountId, summaryFromRecord(nextLatest))
    } catch {
      // Leave the existing badge intact on transient follow-up lookup failure rather than guessing
      // from local history state (which may be reset, mid-reload, filtered, or paginated).
    }
  }

  return {
    bank,
    loadingBank,
    refreshingBank,
    activeAccountId,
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
    loadBank,
    refreshBank,
    openForAccount,
    setHistoryFilter,
    startDetection,
    cancelDetection,
    deleteRecord,
    resetForClose
  }
}
