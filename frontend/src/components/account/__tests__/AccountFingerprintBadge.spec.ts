import { describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import AccountFingerprintBadge from '../AccountFingerprintBadge.vue'
import type { AccountFingerprintSummary } from '@/types'

vi.mock('vue-i18n', async () => {
  const actual = await vi.importActual<typeof import('vue-i18n')>('vue-i18n')
  return {
    ...actual,
    useI18n: () => ({
      t: (key: string) => key
    })
  }
})

describe('AccountFingerprintBadge', () => {
  it('renders untested state and emits open on click', async () => {
    const wrapper = mount(AccountFingerprintBadge, {
      props: { summary: null }
    })
    expect(wrapper.text()).toContain('admin.accounts.fingerprint.verdicts.untested')
    await wrapper.find('[data-testid="account-fingerprint-badge"]').trigger('click')
    expect(wrapper.emitted('open')).toHaveLength(1)
  })

  it('renders suspected substitution with model arrow and confidence percent', () => {
    const summary: AccountFingerprintSummary = {
      id: 42,
      status: 'completed',
      requested_model: 'claude-opus-4-6',
      predicted_model: 'claude-sonnet-4.6',
      predicted_display_name: 'claude-sonnet-4.6',
      verdict: 'suspected_substitution',
      confidence: 0.93,
      model_in_bank: true,
      used_outputs: 3,
      total_outputs: 3,
      duration_ms: 4100,
      created_at: '2026-12-18T08:00:00Z',
      updated_at: '2026-12-18T08:00:04Z',
      finished_at: '2026-12-18T08:00:04Z'
    }
    const wrapper = mount(AccountFingerprintBadge, {
      props: { summary }
    })
    expect(wrapper.text()).toContain('admin.accounts.fingerprint.verdicts.suspectedSubstitution')
    expect(wrapper.text()).toContain('93%')
    expect(wrapper.text()).toContain('claude-opus-4-6 → claude-sonnet-4.6')
  })
})
