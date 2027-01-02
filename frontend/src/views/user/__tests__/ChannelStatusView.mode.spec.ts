import { describe, expect, it, vi, beforeEach } from 'vitest'
import { defineComponent, h } from 'vue'
import { mount } from '@vue/test-utils'

const isProbeMode = vi.fn(() => false)

vi.mock('@/utils/featureFlags', () => ({
  isChannelMonitorProbeMode: () => isProbeMode(),
}))

vi.mock('../ChannelStatusProbeView.vue', () => ({
  default: defineComponent({ name: 'ChannelStatusProbeView', setup: () => () => h('div', { 'data-testid': 'probe' }) }),
}))
vi.mock('../ChannelStatusPassiveView.vue', () => ({
  default: defineComponent({ name: 'ChannelStatusPassiveView', setup: () => () => h('div', { 'data-testid': 'passive' }) }),
}))

import ChannelStatusView from '../ChannelStatusView.vue'

describe('ChannelStatusView mode switch', () => {
  beforeEach(() => {
    isProbeMode.mockReset()
  })

  it('renders passive view when not in probe mode', () => {
    isProbeMode.mockReturnValue(false)
    const wrapper = mount(ChannelStatusView)
    expect(wrapper.find('[data-testid="passive"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="probe"]').exists()).toBe(false)
  })

  it('renders probe view when in probe mode', () => {
    isProbeMode.mockReturnValue(true)
    const wrapper = mount(ChannelStatusView)
    expect(wrapper.find('[data-testid="probe"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="passive"]').exists()).toBe(false)
  })
})
