import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import AccountsView from '../AccountsView.vue'
import type { AccountListItem } from '@/types'

const {
  listAccounts,
  listWithEtag,
  getBatchTodayStats,
  getAllProxies,
  getAllGroups
} = vi.hoisted(() => ({
  listAccounts: vi.fn(),
  listWithEtag: vi.fn(),
  getBatchTodayStats: vi.fn(),
  getAllProxies: vi.fn(),
  getAllGroups: vi.fn()
}))

vi.mock('@/api/admin', () => ({
  adminAPI: {
    accounts: {
      list: listAccounts,
      listWithEtag,
      getBatchTodayStats,
      getUpstreamBillingProbeSettings: vi.fn().mockResolvedValue({ enabled: true, interval_minutes: 30 }),
      delete: vi.fn(),
      batchClearError: vi.fn(),
      batchRefresh: vi.fn(),
      toggleSchedulable: vi.fn()
    },
    proxies: {
      getAll: getAllProxies,
      getAllWithCount: getAllProxies
    },
    groups: {
      getAll: getAllGroups
    }
  }
}))

vi.mock('@/stores/app', () => ({
  useAppStore: () => ({
    showError: vi.fn(),
    showSuccess: vi.fn(),
    showInfo: vi.fn()
  })
}))

vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({
    token: 'admin-token',
    isAdmin: true,
    isSimpleMode: false
  })
}))

vi.mock('vue-i18n', async () => {
  const actual = await vi.importActual<typeof import('vue-i18n')>('vue-i18n')
  return {
    ...actual,
    useI18n: () => ({
      t: (key: string) => key
    })
  }
})

const AccountFingerprintModalStub = {
  name: 'AccountFingerprintModal',
  props: ['show', 'account'],
  emits: ['close', 'updated'],
  template: '<div data-test="fp-modal" :data-show="String(show)" :data-account-id="account?.id ?? \'\'"></div>'
}

const DataTableStub = {
  props: ['columns', 'data'],
  template: `
    <div data-test="data-table">
      <div v-for="row in data" :key="row.id" :data-row-id="row.id" :data-verdict="row.latest_fingerprint?.verdict ?? 'none'">
        <slot name="cell-fingerprint" :row="row" />
      </div>
    </div>
  `
}

const baseAccount: AccountListItem = {
  id: 31,
  name: 'Claude Account #31',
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
  schedulable: true,
  latest_fingerprint: null
}

function mountAccountsView() {
  return mount(AccountsView, {
    global: {
      stubs: {
        AppLayout: { template: '<div><slot /></div>' },
        TablePageLayout: {
          template: '<div><slot name="filters" /><slot name="table" /><slot name="pagination" /></div>'
        },
        DataTable: DataTableStub,
        AccountFingerprintModal: AccountFingerprintModalStub,
        AccountTableFilters: true,
        AccountTableActions: true,
        AccountBulkActionsBar: true,
        HelpTooltip: true,
        Pagination: true,
        ConfirmDialog: true,
        AccountActionMenu: true,
        ImportDataModal: true,
        ReAuthAccountModal: true,
        AccountTestModal: true,
        AccountStatsModal: true,
        ScheduledTestsPanel: true,
        SyncFromCrsModal: true,
        TempUnschedStatusModal: true,
        ErrorPassthroughRulesModal: true,
        TLSFingerprintProfilesModal: true,
        CreateAccountModal: true,
        EditAccountModal: true,
        BulkEditAccountModal: true,
        PlatformTypeBadge: true,
        AccountCapacityCell: true,
        AccountStatusIndicator: true,
        AccountTodayStatsCell: true,
        AccountGroupsCell: true,
        AccountUsageCell: true,
        AccountPoolCard: true,
        TotpStepUpDialog: true,
        Icon: true
      }
    }
  })
}

describe('AccountsView per-account model fingerprint integration', () => {
  beforeEach(() => {
    localStorage.clear()
    listAccounts.mockReset()
    listWithEtag.mockReset()
    getBatchTodayStats.mockReset()
    getAllProxies.mockReset()
    getAllGroups.mockReset()
    getBatchTodayStats.mockResolvedValue({ stats: {} })
    getAllProxies.mockResolvedValue([])
    getAllGroups.mockResolvedValue([])
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('opens per-account fingerprint modal from row badge and updates that account badge in place', async () => {
    listAccounts.mockResolvedValue({ items: [{ ...baseAccount }], total: 1, page: 1, page_size: 20, pages: 1 })
    listWithEtag.mockResolvedValue({ notModified: true, etag: '"e1"', data: null })

    const wrapper = mountAccountsView()
    await flushPromises()

    expect(wrapper.find('[data-row-id="31"]').attributes('data-verdict')).toBe('none')
    await wrapper.find('[data-testid="account-fingerprint-badge"]').trigger('click')
    await flushPromises()

    const modal = wrapper.findComponent(AccountFingerprintModalStub)
    expect(modal.props('show')).toBe(true)
    expect(modal.props('account')?.id).toBe(31)

    // Emit completion from modal -> account row updates immediately without full reload.
    modal.vm.$emit('updated', {
      accountId: 31,
      summary: {
        id: 901,
        status: 'completed',
        requested_model: 'claude-opus-4-6',
        predicted_display_name: 'claude-opus-4.6',
        verdict: 'matched',
        confidence: 0.96,
        model_in_bank: true,
        used_outputs: 3,
        total_outputs: 3,
        duration_ms: 4200,
        created_at: '2026-12-18T08:00:00Z',
        updated_at: '2026-12-18T08:00:04Z'
      }
    })
    await flushPromises()

    expect(wrapper.find('[data-row-id="31"]').attributes('data-verdict')).toBe('matched')
    wrapper.unmount()
  })

  it('replaces account row on incremental ETag auto-refresh when updated_at is unchanged and only latest_fingerprint changed', async () => {
    vi.useFakeTimers()
    localStorage.setItem('account-auto-refresh', JSON.stringify({ enabled: true, interval_seconds: 5 }))

    listAccounts.mockResolvedValue({ items: [{ ...baseAccount }], total: 1, page: 1, page_size: 20, pages: 1 })
    listWithEtag.mockResolvedValue({
      notModified: false,
      etag: '"e2"',
      data: {
        items: [
          {
            ...baseAccount,
            // Intentionally identical account updated_at; ONLY latest_fingerprint changed.
            updated_at: baseAccount.updated_at,
            latest_fingerprint: {
              id: 902,
              status: 'completed',
              requested_model: 'claude-opus-4-6',
              predicted_display_name: 'claude-sonnet-4.6',
              verdict: 'suspected_substitution',
              confidence: 0.93,
              model_in_bank: true,
              used_outputs: 3,
              total_outputs: 3,
              duration_ms: 5100,
              created_at: '2026-12-18T08:10:00Z',
              updated_at: '2026-12-18T08:10:05Z'
            }
          }
        ],
        total: 1,
        page: 1,
        page_size: 20,
        pages: 1
      }
    })

    const wrapper = mountAccountsView()
    await flushPromises()

    expect(wrapper.find('[data-row-id="31"]').attributes('data-verdict')).toBe('none')

    // Advance past 5-second auto-refresh interval.
    await vi.advanceTimersByTimeAsync(6000)
    await flushPromises()

    expect(listWithEtag).toHaveBeenCalled()
    expect(wrapper.find('[data-row-id="31"]').attributes('data-verdict')).toBe('suspected_substitution')
    wrapper.unmount()
  })
})
