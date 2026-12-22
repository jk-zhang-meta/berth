import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import AccountFingerprintModal from '../AccountFingerprintModal.vue'
import type { Account, AccountFingerprintRecord, FingerprintProgressEvent } from '@/types'

const {
  getBankStatus,
  refreshBank,
  listByAccount,
  deleteByAccount,
  runAccountFingerprintStream,
  getAvailableModels
} = vi.hoisted(() => ({
  getBankStatus: vi.fn(),
  refreshBank: vi.fn(),
  listByAccount: vi.fn(),
  deleteByAccount: vi.fn(),
  runAccountFingerprintStream: vi.fn(),
  getAvailableModels: vi.fn()
}))

vi.mock('@/api/admin', () => ({
  adminAPI: {
    accounts: {
      getAvailableModels
    },
    accountFingerprint: {
      getBankStatus,
      refreshBank,
      listByAccount,
      deleteByAccount,
      runAccountFingerprintStream
    }
  }
}))

vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({
    isAdmin: true
  })
}))

vi.mock('@/stores/app', () => ({
  useAppStore: () => ({
    showSuccess: vi.fn(),
    showError: vi.fn(),
    showInfo: vi.fn()
  })
}))

vi.mock('vue-i18n', async () => {
  const actual = await vi.importActual<typeof import('vue-i18n')>('vue-i18n')
  return {
    ...actual,
    useI18n: () => ({
      t: (key: string, params?: Record<string, unknown>) =>
        params ? `${key}:${JSON.stringify(params)}` : key
    })
  }
})

const accountA: Account = {
  id: 101,
  name: 'Claude Primary',
  platform: 'anthropic',
  type: 'oauth',
  credentials: {},
  extra: {},
  proxy_id: null,
  concurrency: 2,
  priority: 1,
  rate_multiplier: 1,
  status: 'active',
  error_message: '',
  last_used_at: null,
  created_at: '2026-12-18T00:00:00Z',
  updated_at: '2026-12-18T00:00:00Z',
  schedulable: true
}

const accountB: Account = {
  ...accountA,
  id: 202,
  name: 'OpenAI Primary',
  platform: 'openai'
}

const sampleRecordA: AccountFingerprintRecord = {
  id: 501,
  account_id: 101,
  status: 'completed',
  trigger_source: 'manual',
  requested_model: 'claude-opus-4-6',
  upstream_model: 'claude-opus-4-6',
  expected_identity: 'claude-opus-4.6',
  predicted_model: 'claude-sonnet-4.6',
  predicted_display_name: 'claude-sonnet-4.6',
  predicted_family: 'claude',
  predicted_family_name: 'Claude',
  decision: 'scored',
  verdict: 'suspected_substitution',
  verdict_reason: 'calibrated_identity_mismatch',
  confidence: 0.92,
  requested_model_probability: 0.04,
  requested_model_rank: 3,
  ranking_score: 2.1,
  probability_status: 'reference_calibrated',
  probability_scope: 'reference-closed-set',
  used_outputs: 3,
  total_outputs: 3,
  model_in_bank: true,
  model_like: true,
  sdk_version: 'v0.3.0',
  bank_built_at: '2026-12-17T10:18:43.421Z',
  detector_sha256: 'abc',
  bank_sha256: 'def',
  verdict_policy_version: 'v1',
  protocol: 'anthropic_messages',
  prompt_profile: 'claude_code_oauth',
  observed_concurrency: 1,
  advisor_eligible: false,
  advisor_exclusion_reason: 'manual_trigger',
  top_candidates: [
    { model: 'claude-sonnet-4.6', display_name: 'claude-sonnet-4.6', family: 'claude', family_name: 'Claude', score: 2.1, probability: 0.92 },
    { model: 'claude-opus-4.6', display_name: 'claude-opus-4.6', family: 'claude', family_name: 'Claude', score: 0.8, probability: 0.04 }
  ],
  samples: [
    { index: 0, state: 'complete', parsed_numbers: 310, expected_count: 310, minimum_numbers: 171, accepted: true, raw_out_of_range_count: 0, first_byte_ms: 420, duration_ms: 1900 }
  ],
  sequence: { autocorrelation: 0.02, small_step_share: 0.14, model_like: true },
  duration_ms: 5800,
  started_at: '2026-12-18T08:00:00Z',
  finished_at: '2026-12-18T08:00:06Z',
  created_at: '2026-12-18T08:00:00Z',
  updated_at: '2026-12-18T08:00:06Z'
}

const sampleRecordB: AccountFingerprintRecord = {
  ...sampleRecordA,
  id: 602,
  account_id: 202,
  requested_model: 'gpt-6-astra',
  upstream_model: 'gpt-6-astra',
  expected_identity: 'gpt-6-astra',
  predicted_model: 'gpt-6-astra',
  predicted_display_name: 'gpt-6-astra/6.1-sol',
  verdict: 'matched'
}

function mountModal(account: Account | null = accountA) {
  return mount(AccountFingerprintModal, {
    props: {
      show: true,
      account
    },
    global: {
      stubs: {
        BaseDialog: { template: '<div><slot /><slot name="footer" /></div>' },
        Select: {
          props: ['modelValue', 'options'],
          emits: ['update:modelValue'],
          template: '<select data-testid="model-select" :value="modelValue" @change="$emit(\'update:modelValue\', $event.target.value)"><option v-for="o in options" :key="o.id" :value="o.id">{{ o.display_name }}</option></select>'
        },
        Icon: true
      }
    }
  })
}

describe('AccountFingerprintModal', () => {
  beforeEach(() => {
    getBankStatus.mockReset()
    refreshBank.mockReset()
    listByAccount.mockReset()
    deleteByAccount.mockReset()
    runAccountFingerprintStream.mockReset()
    getAvailableModels.mockReset()

    getBankStatus.mockResolvedValue({
      ready: true,
      sdk_version: 'v0.3.0',
      bank_built_at: '2026-12-17T10:18:43.421Z',
      model_count: 83,
      models: [
        { id: 'claude-opus-4.6', display_name: 'claude-opus-4.6', family: 'claude', family_name: 'Claude' },
        { id: 'claude-sonnet-4.6', display_name: 'claude-sonnet-4.6', family: 'claude', family_name: 'Claude' },
        { id: 'gpt-6-astra', display_name: 'gpt-6-astra/6.1-sol', family: 'gpt', family_name: 'GPT' }
      ]
    })
    getAvailableModels.mockResolvedValue([
      { id: 'gpt-image-2', display_name: 'GPT Image 2' },
      { id: 'claude-opus-4-6', display_name: 'Claude Opus 4.6' },
      { id: 'claude-sonnet-4-6', display_name: 'Claude Sonnet 4.6' }
    ])
    listByAccount.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20, pages: 0 })
  })

  it('filters out image models, runs SSE detection for one account, and emits updated summary', async () => {
    runAccountFingerprintStream.mockImplementation(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 501, model: 'claude-opus-4-6' })
        onEvent({ type: 'completed', test_id: 501, model: 'claude-opus-4-6', record: sampleRecordA })
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()

    // Image model must be filtered out; text models kept.
    const options = wrapper.findAll('option').map((o) => o.attributes('value'))
    expect(options).toEqual(['claude-opus-4-6', 'claude-sonnet-4-6'])

    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()

    expect(runAccountFingerprintStream).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).toContain('claude-sonnet-4.6')
    const emitted = wrapper.emitted('updated')
    expect(emitted).toBeTruthy()
    expect(emitted![0][0]).toMatchObject({
      accountId: 101,
      summary: { id: 501, verdict: 'suspected_substitution' }
    })
    wrapper.unmount()
  })

  it('isolates SSE events when switching from account A to account B', async () => {
    let emitAccountA: ((ev: FingerprintProgressEvent) => void) | null = null
    runAccountFingerprintStream.mockImplementation(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        emitAccountA = onEvent
        await new Promise(() => {}) // stays open until aborted
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()
    void wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()

    // Switch modal to account B while A's stream is still pending.
    await wrapper.setProps({ account: accountB })
    await flushPromises()

    // Late event arriving from account A must NOT contaminate account B's view or emit updates.
    emitAccountA?.({ type: 'completed', test_id: 501, model: 'claude-opus-4-6', record: sampleRecordA })
    await flushPromises()

    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').exists()).toBe(false)
    expect(wrapper.emitted('updated')).toBeFalsy()
    wrapper.unmount()
  })

  it('H-02 disables delete button for running records', async () => {
    const runningRecord: AccountFingerprintRecord = { ...sampleRecordA, id: 509, status: 'running', verdict: 'failed' }
    listByAccount.mockResolvedValueOnce({ items: [runningRecord], total: 1, page: 1, page_size: 20, pages: 1 })

    const wrapper = mountModal(accountA)
    await flushPromises()

    const delBtn = wrapper.find('[data-testid="delete-fp-record-btn"]')
    expect(delBtn.attributes('disabled')).toBeDefined()
    await delBtn.trigger('click')
    await flushPromises()
    expect(deleteByAccount).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('H-06 prevents cross-account summary contamination when delete follow-up fetch fails after switching accounts', async () => {
    let rejectFollowUpA: ((err: Error) => void) | null = null
    listByAccount.mockImplementation((accountId: number, params?: { exclude_cancelled?: string }) => {
      if (accountId === 101 && params?.exclude_cancelled === '1') {
        return new Promise((_resolve, reject) => {
          rejectFollowUpA = reject
        })
      }
      if (accountId === 101) {
        return Promise.resolve({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
      }
      return Promise.resolve({ items: [sampleRecordB], total: 1, page: 1, page_size: 20, pages: 1 })
    })
    deleteByAccount.mockResolvedValue({ deleted: true, id: 501 })

    const wrapper = mountModal(accountA)
    await flushPromises()

    // Trigger delete on account A; delete succeeds, follow-up listByAccount(101, exclude_cancelled=1) is pending.
    void wrapper.find('[data-testid="delete-fp-record-btn"]').trigger('click')
    await flushPromises()

    // Switch modal to account B, which loads account B's history into shared composable state.
    await wrapper.setProps({ account: accountB })
    await flushPromises()

    // Now account A's stale follow-up request rejects -> catch block must NOT emit B's record under account A!
    rejectFollowUpA?.(new Error('network reset'))
    await flushPromises()

    expect(wrapper.emitted('updated')).toBeFalsy()
    wrapper.unmount()
  })

  it('M-07 shows stream-interrupted error and reconciles server history when SSE ends without terminal event', async () => {
    listByAccount
      .mockResolvedValueOnce({ items: [], total: 0, page: 1, page_size: 20, pages: 0 }) // openForAccount
      .mockResolvedValueOnce({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 }) // reconcile loadHistory
      .mockResolvedValueOnce({ items: [sampleRecordA], total: 1, page: 1, page_size: 1, pages: 1 }) // reconcile latest non-cancelled

    runAccountFingerprintStream.mockImplementation(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 501, model: 'claude-opus-4-6' })
        // Stream resolves cleanly (EOF) without sending completed/failed/cancelled.
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()

    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-testid="run-error-alert"]').text()).toContain('admin.accounts.fingerprint.streamInterrupted')
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).toContain('claude-sonnet-4.6')
    expect(wrapper.emitted('updated')?.[0]?.[0]).toMatchObject({
      accountId: 101,
      summary: { id: 501, verdict: 'suspected_substitution' }
    })
    wrapper.unmount()
  })

  it('M-08 reloads filtered history when selectedModelId changes while current_model filter is active', async () => {
    const sonnetRecord: AccountFingerprintRecord = {
      ...sampleRecordA,
      id: 502,
      requested_model: 'claude-sonnet-4-6',
      upstream_model: 'claude-sonnet-4-6',
      expected_identity: 'claude-sonnet-4.6',
      predicted_model: 'claude-sonnet-4.6',
      predicted_display_name: 'claude-sonnet-4.6',
      verdict: 'matched'
    }
    listByAccount.mockImplementation((_accountId: number, params?: { model_id?: string }) => {
      if (params?.model_id === 'claude-sonnet-4-6') {
        return Promise.resolve({ items: [sonnetRecord], total: 1, page: 1, page_size: 20, pages: 1 })
      }
      return Promise.resolve({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
    })

    const wrapper = mountModal(accountA)
    await flushPromises()

    // Switch filter to current model (claude-opus-4-6).
    await wrapper.find('[data-testid="filter-current-model-btn"]').trigger('click')
    await flushPromises()
    expect(listByAccount).toHaveBeenLastCalledWith(
      101,
      expect.objectContaining({ model_id: 'claude-opus-4-6' }),
      expect.anything()
    )

    // Change model selector to claude-sonnet-4-6 -> must auto-reload history for claude-sonnet-4-6.
    await wrapper.find('[data-testid="model-select"]').setValue('claude-sonnet-4-6')
    await flushPromises()
    expect(listByAccount).toHaveBeenLastCalledWith(
      101,
      expect.objectContaining({ model_id: 'claude-sonnet-4-6' }),
      expect.anything()
    )
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).toContain('claude-sonnet-4-6')
    wrapper.unmount()
  })

  it('M-07 reconciles server history when SSE stream rejects with a network read error', async () => {
    listByAccount
      .mockResolvedValueOnce({ items: [], total: 0, page: 1, page_size: 20, pages: 0 })
      .mockResolvedValueOnce({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
      .mockResolvedValueOnce({ items: [sampleRecordA], total: 1, page: 1, page_size: 1, pages: 1 })

    runAccountFingerprintStream.mockRejectedValueOnce(new Error('network stream reset'))

    const wrapper = mountModal(accountA)
    await flushPromises()

    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-testid="run-error-alert"]').text()).toContain('network stream reset')
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).toContain('claude-sonnet-4.6')
    wrapper.unmount()
  })

  it('M-08 clears previous model history when filtered model reload fails', async () => {
    listByAccount.mockImplementation((_accountId: number, params?: { model_id?: string }) => {
      if (params?.model_id === 'claude-sonnet-4-6') {
        return Promise.reject(new Error('backend timeout'))
      }
      return Promise.resolve({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
    })

    const wrapper = mountModal(accountA)
    await flushPromises()
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').exists()).toBe(true)

    await wrapper.find('[data-testid="filter-current-model-btn"]').trigger('click')
    await flushPromises()

    await wrapper.find('[data-testid="model-select"]').setValue('claude-sonnet-4-6')
    await flushPromises()

    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="run-error-alert"]').text()).toContain('backend timeout')
    wrapper.unmount()
  })

  it('prevents delayed same-account delete follow-up from overwriting a newer SSE completion summary', async () => {
    let resolveDeleteFollowUp: ((val: unknown) => void) | null = null
    listByAccount.mockImplementation((_accountId: number, params?: { exclude_cancelled?: string }) => {
      if (params?.exclude_cancelled === '1') {
        return new Promise((resolve) => {
          resolveDeleteFollowUp = resolve
        })
      }
      return Promise.resolve({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
    })
    deleteByAccount.mockResolvedValue({ deleted: true, id: 501 })

    const newerRecord: AccountFingerprintRecord = {
      ...sampleRecordA,
      id: 777,
      verdict: 'matched',
      predicted_model: 'claude-opus-4.6',
      predicted_display_name: 'claude-opus-4.6'
    }
    runAccountFingerprintStream.mockImplementationOnce(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 777, model: 'claude-opus-4-6' })
        onEvent({ type: 'completed', test_id: 777, model: 'claude-opus-4-6', record: newerRecord })
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()

    // Start delete; follow-up summary lookup stays pending.
    void wrapper.find('[data-testid="delete-fp-record-btn"]').trigger('click')
    await flushPromises()

    // Run a newer detection on the same account that finishes immediately and emits summary #777.
    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()

    // Now the stale delete follow-up resolves with empty items -> MUST NOT overwrite #777 with null!
    resolveDeleteFollowUp?.({ items: [], total: 0, page: 1, page_size: 1, pages: 0 })
    await flushPromises()

    const emitted = wrapper.emitted('updated') ?? []
    expect(emitted).toHaveLength(1)
    expect(emitted[0][0]).toMatchObject({ accountId: 101, summary: { id: 777, verdict: 'matched' } })
    wrapper.unmount()
  })

  it('Low running-record presentation uses running description instead of failed description', async () => {
    const runningRecord: AccountFingerprintRecord = { ...sampleRecordA, id: 510, status: 'running', verdict: '' as any }
    listByAccount.mockResolvedValueOnce({ items: [runningRecord], total: 1, page: 1, page_size: 20, pages: 1 })

    const wrapper = mountModal(accountA)
    await flushPromises()

    const panelText = wrapper.find('[data-testid="fingerprint-result-panel"]').text()
    expect(panelText).toContain('admin.accounts.fingerprint.descriptions.running')
    expect(panelText).not.toContain('admin.accounts.fingerprint.descriptions.failed')
    wrapper.unmount()
  })

  it('M8 clears stale liveSamples when model-filtered reload fails', async () => {
    listByAccount.mockImplementation((_accountId: number, params?: { model_id?: string }) => {
      if (params?.model_id === 'claude-sonnet-4-6') {
        return Promise.reject(new Error('reload error'))
      }
      return Promise.resolve({ items: [], total: 0, page: 1, page_size: 20, pages: 0 })
    })
    runAccountFingerprintStream.mockImplementationOnce(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 501, model: 'claude-opus-4-6' })
        onEvent({ type: 'completed', test_id: 501, model: 'claude-opus-4-6', record: sampleRecordA })
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()

    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('310 / 310')

    await wrapper.find('[data-testid="filter-current-model-btn"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="model-select"]').setValue('claude-sonnet-4-6')
    await flushPromises()

    expect(wrapper.text()).not.toContain('310 / 310')
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('prevents a delayed history load response from overwriting a newer SSE-completed result', async () => {
    let resolveInitialHistory: ((val: unknown) => void) | null = null
    listByAccount.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveInitialHistory = resolve
        })
    )
    const newerRecord: AccountFingerprintRecord = {
      ...sampleRecordA,
      id: 888,
      verdict: 'matched',
      predicted_model: 'claude-opus-4.6',
      predicted_display_name: 'claude-opus-4.6'
    }
    runAccountFingerprintStream.mockImplementationOnce(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 888, model: 'claude-opus-4-6' })
        onEvent({ type: 'completed', test_id: 888, model: 'claude-opus-4-6', record: newerRecord })
      }
    )

    const wrapper = mountModal(accountA)
    // Wait for models/bank to load while initial history request is still in flight.
    await flushPromises()

    // Select model and complete SSE run while initial history load is still unresolved.
    await wrapper.find('[data-testid="model-select"]').setValue('claude-opus-4-6')
    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).toContain('claude-opus-4.6')

    // Now the stale initial history request resolves with older record #501 ->
    // MUST preserve older record #501 (total = 2) AND keep newer #888 inspected (never overwritten)!
    resolveInitialHistory?.({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
    await flushPromises()

    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).toContain('claude-opus-4.6')
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).not.toContain('suspectedSubstitution')
    expect(wrapper.text()).toContain('admin.accounts.fingerprint.historyTitle:{"total":2}')
    expect(wrapper.findAll('li')).toHaveLength(4) // 2 candidates + 2 merged history items (#888 and #501)
    wrapper.unmount()
  })

  it('preserves live sample progress when switching history filter during an active detection', async () => {
    let emitProgress: ((ev: FingerprintProgressEvent) => void) | null = null
    runAccountFingerprintStream.mockImplementationOnce(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        emitProgress = onEvent
        await new Promise(() => {}) // remains running
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()

    void wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()
    emitProgress?.({
      type: 'sample_completed',
      test_id: 901,
      model: 'claude-opus-4-6',
      sample: {
        index: 0,
        state: 'complete',
        parsed_numbers: 305,
        expected_count: 312,
        minimum_numbers: 172,
        accepted: true,
        raw_out_of_range_count: 0,
        duration_ms: 1500
      }
    })
    await flushPromises()
    expect(wrapper.text()).toContain('305 / 312')

    // Switch history filter while run is active -> live sample 1 progress MUST remain intact.
    await wrapper.find('[data-testid="filter-current-model-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('305 / 312')
    wrapper.unmount()
  })

  it('clears loadingHistory when deleteRecord completes during an in-flight history reload', async () => {
    let resolveReload: ((val: unknown) => void) | null = null
    listByAccount
      .mockResolvedValueOnce({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveReload = resolve
          })
      )
      .mockResolvedValueOnce({ items: [], total: 0, page: 1, page_size: 1, pages: 0 })
    deleteByAccount.mockResolvedValueOnce({ deleted: true, id: 501 })

    const wrapper = mountModal(accountA)
    await flushPromises()

    // Trigger filter reload (now in-flight) while simultaneously deleting record #501.
    const delBtn = wrapper.find('[data-testid="delete-fp-record-btn"]')
    void delBtn.trigger('click')
    void wrapper.find('[data-testid="filter-current-model-btn"]').trigger('click')
    await flushPromises()

    // Resolve the in-flight reload; loadingHistory MUST clear (not hang on "common.loading...").
    resolveReload?.({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
    await flushPromises()

    expect(wrapper.text()).not.toContain('common.loading...')
    wrapper.unmount()
  })

  it('gives terminal SSE record precedence over a stale running row with the same ID in a delayed history response', async () => {
    let resolveInitialHistory: ((val: unknown) => void) | null = null
    listByAccount.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveInitialHistory = resolve
        })
    )
    const completedRecord: AccountFingerprintRecord = {
      ...sampleRecordA,
      id: 888,
      status: 'completed',
      verdict: 'matched',
      predicted_model: 'claude-opus-4.6',
      predicted_display_name: 'claude-opus-4.6'
    }
    runAccountFingerprintStream.mockImplementationOnce(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 888, model: 'claude-opus-4-6' })
        onEvent({ type: 'completed', test_id: 888, model: 'claude-opus-4-6', record: completedRecord })
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()
    await wrapper.find('[data-testid="model-select"]').setValue('claude-opus-4-6')
    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()

    // Delayed history response returns stale 'running' snapshot for the SAME ID #888 + older #501.
    const staleRunningRow: AccountFingerprintRecord = {
      ...sampleRecordA,
      id: 888,
      status: 'running',
      verdict: '' as any,
      predicted_model: '',
      predicted_display_name: ''
    }
    resolveInitialHistory?.({ items: [staleRunningRow, sampleRecordA], total: 2, page: 1, page_size: 20, pages: 1 })
    await flushPromises()

    // Completed SSE state for #888 MUST win over the stale 'running' row and keep total=2.
    const panelText = wrapper.find('[data-testid="fingerprint-result-panel"]').text()
    expect(panelText).toContain('admin.accounts.fingerprint.verdicts.matched')
    expect(panelText).not.toContain('admin.accounts.fingerprint.verdicts.running')
    expect(wrapper.text()).toContain('admin.accounts.fingerprint.historyTitle:{"total":2}')
    wrapper.unmount()
  })

  it('preserves all multiple SSE completions and accurate total during a single pending history request', async () => {
    let resolveInitialHistory: ((val: unknown) => void) | null = null
    listByAccount.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveInitialHistory = resolve
        })
    )
    const sseRec1: AccountFingerprintRecord = {
      ...sampleRecordA,
      id: 888,
      verdict: 'matched',
      predicted_model: 'claude-opus-4.6',
      predicted_display_name: 'claude-opus-4.6'
    }
    const sseRec2: AccountFingerprintRecord = {
      ...sampleRecordA,
      id: 889,
      verdict: 'inconclusive',
      predicted_model: 'claude-sonnet-4.6',
      predicted_display_name: 'claude-sonnet-4.6'
    }
    runAccountFingerprintStream
      .mockImplementationOnce(async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 888, model: 'claude-opus-4-6' })
        onEvent({ type: 'completed', test_id: 888, model: 'claude-opus-4-6', record: sseRec1 })
      })
      .mockImplementationOnce(async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void) => {
        onEvent({ type: 'started', test_id: 889, model: 'claude-opus-4-6' })
        onEvent({ type: 'completed', test_id: 889, model: 'claude-opus-4-6', record: sseRec2 })
      })

    const wrapper = mountModal(accountA)
    await flushPromises()
    await wrapper.find('[data-testid="model-select"]').setValue('claude-opus-4-6')

    // Run TWO detections to completion while initial history load is still unresolved.
    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()

    // Initial history resolves with older record #501 (total=1) -> merged total MUST be 3 (#889, #888, #501).
    resolveInitialHistory?.({ items: [sampleRecordA], total: 1, page: 1, page_size: 20, pages: 1 })
    await flushPromises()

    expect(wrapper.text()).toContain('admin.accounts.fingerprint.historyTitle:{"total":3}')
    expect(wrapper.find('[data-testid="fingerprint-result-panel"]').text()).toContain('admin.accounts.fingerprint.verdicts.inconclusive')
    expect(wrapper.findAll('li')).toHaveLength(5) // 2 candidates + 3 history items (#889, #888, #501)
    wrapper.unmount()
  })

  it('marks unfinished samples cancelled and reconciles persisted history when stopping the first active run', async () => {
    let emitEvent: ((ev: FingerprintProgressEvent) => void) | null = null
    runAccountFingerprintStream.mockImplementationOnce(
      async (_accountId: number, _payload: unknown, onEvent: (ev: FingerprintProgressEvent) => void, signal?: AbortSignal) => {
        emitEvent = onEvent
        await new Promise((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            const abortErr = new Error('Aborted')
            abortErr.name = 'AbortError'
            reject(abortErr)
          })
        })
      }
    )

    const wrapper = mountModal(accountA)
    await flushPromises()

    void wrapper.find('[data-testid="start-fingerprint-btn"]').trigger('click')
    await flushPromises()
    emitEvent?.({
      type: 'sample_started',
      test_id: 950,
      model: 'claude-opus-4-6',
      sample: {
        index: 0,
        state: 'running',
        parsed_numbers: 0,
        expected_count: 312,
        minimum_numbers: 172,
        accepted: false,
        raw_out_of_range_count: 0,
        duration_ms: 0
      }
    })
    await flushPromises()
    expect(wrapper.text()).toContain('admin.accounts.fingerprint.sampleStates.running')

    const callsBeforeStop = listByAccount.mock.calls.length
    await wrapper.find('[data-testid="cancel-fingerprint-btn"]').trigger('click')
    await flushPromises()

    expect(wrapper.text()).not.toContain('admin.accounts.fingerprint.sampleStates.running')
    expect(wrapper.text()).toContain('admin.accounts.fingerprint.sampleStates.cancelled')
    expect(listByAccount.mock.calls.length).toBeGreaterThan(callsBeforeStop)
    wrapper.unmount()
  })
})
