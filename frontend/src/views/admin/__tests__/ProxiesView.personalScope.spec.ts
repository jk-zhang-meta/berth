import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { reactive } from 'vue'
import { flushPromises, shallowMount } from '@vue/test-utils'
import ProxiesView from '../ProxiesView.vue'

const { listProxies, getAllWithCount, deleteProxy, listUsers, showError } = vi.hoisted(() => ({
  listProxies: vi.fn(),
  getAllWithCount: vi.fn(),
  deleteProxy: vi.fn(),
  listUsers: vi.fn(),
  showError: vi.fn(),
}))

const mockRoute = reactive({
  path: '/proxies',
  meta: { requiresAuth: true, requiresAdmin: false },
})

vi.mock('vue-router', () => ({
  useRoute: () => mockRoute,
}))

vi.mock('@/api/admin', () => ({
  adminAPI: {
    proxies: {
      list: listProxies,
      getAllWithCount,
      delete: deleteProxy,
    },
    users: {
      list: listUsers,
    },
  },
}))

vi.mock('@/stores/app', () => ({
  useAppStore: () => ({
    showError,
    showSuccess: vi.fn(),
    showInfo: vi.fn(),
  }),
}))

vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({
    isAdmin: true,
    user: { id: 1, email: 'admin@berth.local', role: 'admin' },
  }),
}))

vi.mock('vue-i18n', async () => ({
  ...(await vi.importActual<typeof import('vue-i18n')>('vue-i18n')),
  useI18n: () => ({ t: (key: string) => key }),
}))

const mountView = () =>
  shallowMount(ProxiesView, {
    global: {
      stubs: {
        AppLayout: { template: '<div><slot /></div>' },
        BerthEdgeIpPanel: {
          props: ['isAdmin'],
          template: '<div data-test="edge-ip-panel" :data-is-admin="String(isAdmin)" />',
        },
        TablePageLayout: {
          template: '<div><slot name="filters" /><slot name="table" /><slot name="pagination" /></div>',
        },
        DataTable: {
          props: ['data'],
          template: `<div data-test="rows">
            <div v-for="row in data" :key="row.id" :data-row-id="row.id">
              <slot name="cell-name" :row="row" :value="row.name" />
              <slot name="cell-actions" :row="row" />
            </div>
          </div>`,
        },
        ConfirmDialog: {
          props: ['show'],
          emits: ['confirm', 'cancel'],
          template: '<button v-if="show" data-test="confirm-delete" @click="$emit(\'confirm\')">confirm</button>',
        },
        Select: {
          props: ['modelValue', 'options', 'placeholder'],
          emits: ['update:modelValue', 'change'],
          template: `<select :data-filter="placeholder" :value="modelValue"
            @change="$emit('update:modelValue', $event.target.value); $emit('change', $event.target.value)">
            <option v-for="option in options" :key="String(option.value)" :value="option.value">{{ option.label }}</option>
          </select>`,
        },
      },
    },
  })

let wrapper: ReturnType<typeof mountView> | null = null

beforeEach(() => {
  vi.clearAllMocks()
  mockRoute.path = '/proxies'
  mockRoute.meta = { requiresAuth: true, requiresAdmin: false }
  getAllWithCount.mockResolvedValue([])
  listUsers.mockResolvedValue({
    items: [
      { id: 1, email: 'admin@berth.local' },
      { id: 25, email: 'user25@berth.local' },
    ],
  })
  listProxies.mockResolvedValue({
    items: [
      {
        id: 11,
        name: 'edge-landing-Houston(Host)-u1',
        protocol: 'https',
        host: 'node-1.edge.internal',
        port: 443,
        status: 'active',
        account_count: 0,
        owner_user_id: 1,
        owner_label: 'admin@berth.local',
      },
    ],
    total: 1,
    pages: 1,
  })
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
})

describe('ProxiesView personal (/proxies) vs platform admin (/admin/proxies) separation', () => {
  it('behaves identically to a normal user on /proxies even when logged in as admin', async () => {
    wrapper = mountView()
    await flushPromises()

    expect(wrapper.get('[data-test="edge-ip-panel"]').attributes('data-is-admin')).toBe('false')
    expect(wrapper.text()).not.toContain('admin.proxies.dataImport')
    expect(wrapper.text()).not.toContain('admin.proxies.dataExport')
    expect(wrapper.find('select[data-filter="全部用户"]').exists()).toBe(false)
    expect(listUsers).not.toHaveBeenCalled()

    expect(listProxies).toHaveBeenLastCalledWith(
      1,
      expect.any(Number),
      expect.objectContaining({ owner_user_id: '1' }),
      { signal: expect.any(AbortSignal) },
    )
    expect(getAllWithCount).toHaveBeenCalledWith('1')
  })

  it('switches to full admin mode and reloads when navigating from /proxies to /admin/proxies', async () => {
    wrapper = mountView()
    await flushPromises()
    listProxies.mockClear()
    getAllWithCount.mockClear()

    mockRoute.path = '/admin/proxies'
    mockRoute.meta = { requiresAuth: true, requiresAdmin: true }
    await flushPromises()

    expect(wrapper.get('[data-test="edge-ip-panel"]').attributes('data-is-admin')).toBe('true')
    expect(wrapper.text()).toContain('admin.proxies.dataImport')
    expect(wrapper.text()).toContain('admin.proxies.dataExport')
    expect(wrapper.text()).toContain('admin@berth.local')
    expect(listUsers).toHaveBeenCalledTimes(1)
    expect(wrapper.find('select[data-filter="全部用户"]').exists()).toBe(true)

    const [, , adminFilters] = listProxies.mock.lastCall!
    expect(adminFilters).not.toHaveProperty('owner_user_id')
    expect(getAllWithCount).toHaveBeenLastCalledWith()

    // Admin can filter by owner user_id=25 in platform view
    await wrapper.get('select[data-filter="全部用户"]').setValue('25')
    await flushPromises()
    expect(listProxies).toHaveBeenLastCalledWith(
      1,
      expect.any(Number),
      expect.objectContaining({ owner_user_id: '25' }),
      { signal: expect.any(AbortSignal) },
    )
  })

  it('surfaces exact backend 409 error message when deleting a managed proxy fails', async () => {
    const detail = 'proxy is managed and in use: revoke the landing node grant first'
    deleteProxy.mockRejectedValueOnce({
      status: 409,
      code: 409,
      reason: 'PROXY_MANAGED_IN_USE',
      message: detail,
    })

    wrapper = mountView()
    await flushPromises()

    await wrapper.findAll('button').find((btn) => btn.text().includes('common.delete'))!.trigger('click')
    await flushPromises()
    await wrapper.get('[data-test="confirm-delete"]').trigger('click')
    await flushPromises()

    expect(showError).toHaveBeenCalledWith(detail)
  })
})
