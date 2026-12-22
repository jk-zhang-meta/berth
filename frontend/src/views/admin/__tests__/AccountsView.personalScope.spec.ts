import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { reactive } from 'vue'
import { flushPromises, mount } from '@vue/test-utils'
import AccountsView from '../AccountsView.vue'

const {
  listAccounts,
  listWithEtag,
  getBatchTodayStats,
  getAllProxiesWithCount,
  getAllGroups,
  listUsers,
  getUpstreamBillingProbeSettings,
} = vi.hoisted(() => ({
  listAccounts: vi.fn(),
  listWithEtag: vi.fn(),
  getBatchTodayStats: vi.fn(),
  getAllProxiesWithCount: vi.fn(),
  getAllGroups: vi.fn(),
  listUsers: vi.fn(),
  getUpstreamBillingProbeSettings: vi.fn(),
}))

const mockRoute = reactive({
  path: '/accounts',
  meta: { requiresAuth: true, requiresAdmin: false },
})

vi.mock('vue-router', () => ({
  useRoute: () => mockRoute,
}))

vi.mock('@/api/admin', () => ({
  adminAPI: {
    accounts: {
      list: listAccounts,
      listWithEtag,
      getBatchTodayStats,
      getUpstreamBillingProbeSettings,
      delete: vi.fn(),
    },
    proxies: {
      getAll: getAllProxiesWithCount,
      getAllWithCount: getAllProxiesWithCount,
    },
    groups: {
      getAll: getAllGroups,
    },
    users: {
      list: listUsers,
    },
  },
}))

vi.mock('@/stores/app', () => ({
  useAppStore: () => ({
    showError: vi.fn(),
    showSuccess: vi.fn(),
    showInfo: vi.fn(),
  }),
}))

vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({
    token: 'admin-token',
    isAdmin: true,
    isSimpleMode: false,
    user: { id: 1, email: 'admin@berth.local', role: 'admin' },
  }),
}))

vi.mock('vue-i18n', async () => ({
  ...(await vi.importActual<typeof import('vue-i18n')>('vue-i18n')),
  useI18n: () => ({ t: (key: string) => key }),
}))

const mountView = () =>
  mount(AccountsView, {
    global: {
      stubs: {
        AppLayout: { template: '<div><slot /></div>' },
        TablePageLayout: {
          template: '<div><slot name="filters" /><slot name="table" /><slot name="pagination" /></div>',
        },
        DataTable: {
          props: ['columns', 'data'],
          template: '<div data-test="data-table" />',
        },
        AccountTableFilters: {
          props: ['groups', 'owners', 'showGroupFilter'],
          template:
            '<div data-test="account-filters" :data-groups="(groups || []).length" :data-owners="(owners || []).length" :data-show-group-filter="String(showGroupFilter)" />',
        },
        CreateAccountModal: {
          name: 'CreateAccountModal',
          props: ['show', 'proxies', 'groups', 'adminMode'],
          template: '<div data-test="create-modal" :data-admin-mode="String(adminMode)" :data-groups="(groups || []).length" />',
        },
        EditAccountModal: {
          name: 'EditAccountModal',
          props: ['show', 'account', 'proxies', 'groups', 'adminMode'],
          template: '<div data-test="edit-modal" :data-admin-mode="String(adminMode)" :data-groups="(groups || []).length" />',
        },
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
        BulkEditAccountModal: true,
        PlatformTypeBadge: true,
        AccountCapacityCell: true,
        AccountStatusIndicator: true,
        AccountTodayStatsCell: true,
        AccountGroupsCell: true,
        AccountUsageCell: true,
        AccountPoolCard: true,
        AccountFingerprintModal: true,
        AccountFingerprintBadge: true,
        TotpStepUpDialog: true,
        Icon: true,
      },
    },
  })

let wrapper: ReturnType<typeof mountView> | null = null

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
  mockRoute.path = '/accounts'
  mockRoute.meta = { requiresAuth: true, requiresAdmin: false }
  listAccounts.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20, pages: 0 })
  listWithEtag.mockResolvedValue({ notModified: true, etag: null, data: null })
  getBatchTodayStats.mockResolvedValue({ stats: {} })
  getAllProxiesWithCount.mockResolvedValue([])
  getAllGroups.mockResolvedValue([{ id: 7, name: 'shared-group', platform: 'anthropic' }])
  listUsers.mockResolvedValue({ items: [{ id: 1, email: 'admin@berth.local' }, { id: 25, email: 'u25@berth.local' }] })
  getUpstreamBillingProbeSettings.mockResolvedValue({ enabled: true, interval_minutes: 30 })
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

describe('AccountsView personal (/accounts) vs platform admin (/admin/accounts) separation', () => {
  it('locks /accounts to personal owner_user_id and normal-user UI even for admin users', async () => {
    wrapper = mountView()
    await flushPromises()

    expect(listAccounts).toHaveBeenLastCalledWith(
      1,
      expect.any(Number),
      expect.objectContaining({ owner_user_id: '1' }),
      expect.any(Object),
    )
    expect(getAllProxiesWithCount).toHaveBeenLastCalledWith('1')
    expect(getAllGroups).not.toHaveBeenCalled()
    expect(listUsers).not.toHaveBeenCalled()
    expect(getUpstreamBillingProbeSettings).not.toHaveBeenCalled()

    const filters = wrapper.get('[data-test="account-filters"]')
    expect(filters.attributes('data-groups')).toBe('0')
    expect(filters.attributes('data-owners')).toBe('0')
    expect(filters.attributes('data-show-group-filter')).toBe('false')
    expect(wrapper.get('[data-test="create-modal"]').attributes('data-admin-mode')).toBe('false')
    expect(wrapper.get('[data-test="edit-modal"]').attributes('data-admin-mode')).toBe('false')
  })

  it('reloads unscoped platform data and restores admin UI when navigating /accounts -> /admin/accounts', async () => {
    wrapper = mountView()
    await flushPromises()
    listAccounts.mockClear()
    getAllProxiesWithCount.mockClear()

    mockRoute.path = '/admin/accounts'
    mockRoute.meta = { requiresAuth: true, requiresAdmin: true }
    await flushPromises()

    expect(listAccounts).toHaveBeenLastCalledWith(
      1,
      expect.any(Number),
      expect.objectContaining({ owner_user_id: '' }),
      expect.any(Object),
    )
    expect(getAllProxiesWithCount).toHaveBeenLastCalledWith()
    expect(getAllGroups).toHaveBeenCalledTimes(1)
    expect(listUsers).toHaveBeenCalledTimes(1)

    const filters = wrapper.get('[data-test="account-filters"]')
    expect(filters.attributes('data-groups')).toBe('1')
    expect(filters.attributes('data-owners')).toBe('2')
    expect(filters.attributes('data-show-group-filter')).toBe('true')
    expect(wrapper.get('[data-test="create-modal"]').attributes('data-admin-mode')).toBe('true')
    expect(wrapper.get('[data-test="edit-modal"]').attributes('data-admin-mode')).toBe('true')
  })
})
