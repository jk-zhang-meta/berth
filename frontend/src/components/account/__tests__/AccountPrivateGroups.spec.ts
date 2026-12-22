import { defineComponent } from 'vue'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import type { Account, AdminGroup } from '@/types'

const { createAccountMock, updateAccountMock, showErrorMock } = vi.hoisted(() => ({
  createAccountMock: vi.fn(),
  updateAccountMock: vi.fn(),
  showErrorMock: vi.fn(),
}))

vi.mock('@/stores/app', () => ({
  useAppStore: () => ({
    showError: showErrorMock,
    showSuccess: vi.fn(),
    showWarning: vi.fn(),
    showInfo: vi.fn(),
  }),
}))

vi.mock('@/stores/auth', () => ({
  useAuthStore: () => ({
    isAdmin: true,
    isSimpleMode: false,
  }),
}))

vi.mock('@/api/admin', () => ({
  adminAPI: {
    accounts: {
      create: createAccountMock,
      update: updateAccountMock,
      checkMixedChannelRisk: vi.fn().mockResolvedValue({ has_risk: false }),
      previewUpstreamGroup: vi.fn(),
      syncUpstreamModels: vi.fn(),
      probeUpstreamBilling: vi.fn(),
    },
    settings: {
      getWebSearchEmulationConfig: vi.fn().mockResolvedValue({ enabled: false, providers: [] }),
      getSettings: vi.fn().mockResolvedValue({}),
    },
    tlsFingerprintProfiles: {
      list: vi.fn().mockResolvedValue([]),
    },
  },
}))

vi.mock('@/api/admin/accounts', () => ({
  getAntigravityDefaultModelMapping: vi.fn().mockResolvedValue([]),
}))

vi.mock('vue-i18n', async () => ({
  ...(await vi.importActual<typeof import('vue-i18n')>('vue-i18n')),
  useI18n: () => ({ t: (key: string) => key }),
}))

import CreateAccountModal from '../CreateAccountModal.vue'
import EditAccountModal from '../EditAccountModal.vue'
import { adminAPI } from '@/api/admin'

const BaseDialogStub = defineComponent({
  name: 'BaseDialog',
  props: { show: { type: Boolean, default: false } },
  template: '<div v-if="show"><slot /><slot name="footer" /></div>',
})

const GroupSelectorStub = defineComponent({
  name: 'GroupSelector',
  props: {
    groups: { type: Array, default: () => [] },
    modelValue: { type: Array, default: () => [] },
  },
  template:
    '<div data-test="group-selector" :data-group-ids="groups.map((g) => g.id).join(\',\')" />',
})

function buildGroup(id: number, name: string, privateOwnerAccountId?: number | null): AdminGroup {
  return {
    id,
    name,
    description: null,
    platform: 'anthropic',
    rate_multiplier: 1,
    is_exclusive: privateOwnerAccountId != null,
    status: 'active',
    subscription_type: 'standard',
    daily_limit_usd: null,
    weekly_limit_usd: null,
    monthly_limit_usd: null,
    long_context_pricing_enabled: false,
    allow_image_generation: false,
    allow_batch_image_generation: false,
    image_count_billing: false,
    image_rate_independent: false,
    image_rate_multiplier: 1,
    batch_image_discount_multiplier: 1,
    batch_image_hold_multiplier: 1,
    image_price_1k: null,
    image_price_2k: null,
    image_price_4k: null,
    video_rate_independent: false,
    video_rate_multiplier: 1,
    video_price_480p: null,
    video_price_720p: null,
    video_price_1080p: null,
    web_search_price_per_call: null,
    search_price_per_1k: null,
    audio_realtime_price_per_min: null,
    audio_tts_price_per_million_chars: null,
    audio_stt_price_per_hour: null,
    peak_rate_enabled: false,
    peak_start: '',
    peak_end: '',
    peak_rate_multiplier: 1,
    claude_code_only: false,
    fallback_group_id: null,
    fallback_group_id_on_invalid_request: null,
    allow_live: false,
    require_oauth_only: false,
    require_privacy_set: false,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    force_openai_fast: false,
    force_openai_ultrafast: false,
    free_openai_fast: false,
    model_pricing: [],
    profit_control_enabled: false,
    profit_min_margin: 0,
    profit_safety_buffer: 0,
    model_routing: null,
    model_routing_enabled: false,
    mcp_xml_inject: false,
    sort_order: id,
    ...(privateOwnerAccountId !== undefined ? { private_owner_account_id: privateOwnerAccountId } : {}),
  }
}

const sampleGroups: AdminGroup[] = [
  buildGroup(7, 'shared-anthropic', null),
  buildGroup(31, 'Claude (private for #26)', 26),
  buildGroup(40, 'Own Private (for #40)', 40),
]

describe('Managed private Berth group filtering & error surfacing in account modals', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.clearAllMocks()
  })

  it('CreateAccountModal excludes all managed private Berth groups from GroupSelector', async () => {
    const wrapper = mount(CreateAccountModal, {
      props: {
        show: true,
        proxies: [],
        groups: sampleGroups,
        adminMode: true,
      },
      global: {
        stubs: {
          BaseDialog: BaseDialogStub,
          GroupSelector: GroupSelectorStub,
          ProxySelector: true,
          Select: true,
          Icon: true,
          HelpTooltip: true,
          ConfirmDialog: true,
          OAuthAuthorizationFlow: true,
          ModelWhitelistSelector: true,
          HeaderOverrideEditor: true,
          GrokBaseUrlPresets: true,
          OpenAIImageSizeTiersField: true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.get('[data-test="group-selector"]').attributes('data-group-ids')).toBe('7')
    wrapper.unmount()
  })

  it('CreateAccountModal hides GroupSelector and skips admin settings when adminMode=false', async () => {
    const wrapper = mount(CreateAccountModal, {
      props: {
        show: true,
        proxies: [],
        groups: sampleGroups,
        adminMode: false,
      },
      global: {
        stubs: {
          BaseDialog: BaseDialogStub,
          GroupSelector: GroupSelectorStub,
          ProxySelector: true,
          Select: true,
          Icon: true,
          HelpTooltip: true,
          ConfirmDialog: true,
          OAuthAuthorizationFlow: true,
          ModelWhitelistSelector: true,
          HeaderOverrideEditor: true,
          GrokBaseUrlPresets: true,
          OpenAIImageSizeTiersField: true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-test="group-selector"]').exists()).toBe(false)
    expect(adminAPI.settings.getSettings).not.toHaveBeenCalled()
    expect(adminAPI.settings.getWebSearchEmulationConfig).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('CreateAccountModal surfaces exact backend 403 PRIVATE_GROUP_FORBIDDEN error message', async () => {
    const exactMessage = "Cannot bind an account into another account's managed private Berth group"
    createAccountMock.mockRejectedValueOnce({
      status: 403,
      code: 403,
      reason: 'PRIVATE_GROUP_FORBIDDEN',
      message: exactMessage,
    })

    const wrapper = mount(CreateAccountModal, {
      props: {
        show: true,
        proxies: [],
        groups: sampleGroups,
        adminMode: true,
      },
      global: {
        stubs: {
          BaseDialog: BaseDialogStub,
          GroupSelector: GroupSelectorStub,
          ProxySelector: true,
          Select: true,
          Icon: true,
          HelpTooltip: true,
          ConfirmDialog: true,
          OAuthAuthorizationFlow: true,
          ModelWhitelistSelector: true,
          HeaderOverrideEditor: true,
          GrokBaseUrlPresets: true,
          OpenAIImageSizeTiersField: true,
        },
      },
    })
    await flushPromises()

    // Switch to API Key account creation and submit
    const vm = wrapper.vm as any
    vm.form.name = 'test-acct'
    vm.form.platform = 'anthropic'
    vm.accountCategory = 'apikey'
    vm.form.type = 'apikey'
    vm.apiKeyValue = 'sk-ant-test-key'
    await flushPromises()

    await wrapper.get('#create-account-form').trigger('submit')
    await flushPromises()

    expect(createAccountMock).toHaveBeenCalledTimes(1)
    expect(showErrorMock).toHaveBeenCalledWith(exactMessage)
    wrapper.unmount()
  })

  it('EditAccountModal excludes foreign private Berth groups while keeping own private group', async () => {
    const account: Account = {
      id: 40,
      name: 'acct-40',
      notes: null,
      platform: 'anthropic',
      type: 'apikey',
      credentials: {},
      extra: {},
      proxy_id: null,
      concurrency: 5,
      priority: 1,
      rate_multiplier: 1,
      status: 'active',
      error_message: '',
      last_used_at: null,
      expires_at: null,
      auto_pause_on_expired: true,
      schedulable: true,
      group_ids: [40],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    } as Account

    const wrapper = mount(EditAccountModal, {
      props: {
        show: true,
        account,
        proxies: [],
        groups: sampleGroups,
        adminMode: true,
      },
      global: {
        stubs: {
          BaseDialog: BaseDialogStub,
          GroupSelector: GroupSelectorStub,
          ProxySelector: true,
          Select: true,
          Icon: true,
          HelpTooltip: true,
          ConfirmDialog: true,
          ModelWhitelistSelector: true,
          HeaderOverrideEditor: true,
          GrokBaseUrlPresets: true,
          OpenAIImageSizeTiersField: true,
        },
      },
    })
    await flushPromises()

    // Shared group #7 + own private group #40 kept; foreign private group #31 (owner=26) excluded!
    expect(wrapper.get('[data-test="group-selector"]').attributes('data-group-ids')).toBe('7,40')
    wrapper.unmount()
  })
})
