import { describe, expect, it } from 'vitest'
import { matchModelInBank } from '../useAccountFingerprint'
import type { FingerprintBankStatus } from '@/types'

const bank: FingerprintBankStatus = {
  ready: true,
  sdk_version: 'v0.3.0',
  model_count: 8,
  models: [
    { id: 'claude-opus-4.6', display_name: 'claude-opus-4.6', family: 'claude', family_name: 'Claude' },
    { id: 'claude-sonnet-4.6', display_name: 'claude-sonnet-4.6', family: 'claude', family_name: 'Claude' },
    { id: 'claude-3.5-sonnet', display_name: 'claude-3.5-sonnet', family: 'claude', family_name: 'Claude' },
    { id: 'claude-3.7-sonnet', display_name: 'claude-3.7-sonnet', family: 'claude', family_name: 'Claude' },
    { id: 'gpt-5', display_name: 'gpt-5', family: 'gpt', family_name: 'GPT' },
    { id: 'gpt-6-astra', display_name: 'gpt-6-astra/6.1-sol', family: 'gpt', family_name: 'GPT' },
    { id: 'deepseek-v4.1-flash-1017', display_name: 'deepseek-v4.1-flash-1017', family: 'deepseek', family_name: 'DeepSeek' },
    { id: 'deepseek-v4.1-flash-1214', display_name: 'deepseek-v4.1-flash-1214', family: 'deepseek', family_name: 'DeepSeek' }
  ]
}

describe('matchModelInBank normalization parity', () => {
  it('normalizes claude-3-5/3-7, thinking/effort suffixes, and hyphenated ISO dates', () => {
    expect(matchModelInBank('claude-3-5-sonnet-20241022', bank)).toBe('claude-3.5-sonnet')
    expect(matchModelInBank('claude-3-7-sonnet-20250219:thinking', bank)).toBe('claude-3.7-sonnet')
    expect(matchModelInBank('anthropic/claude-opus-4-6-thinking', bank)).toBe('claude-opus-4.6')
    expect(matchModelInBank('gpt-5-2025-08-07', bank)).toBe('gpt-5')
    expect(matchModelInBank('gpt-5-2026-11-17:high', bank)).toBe('gpt-5')
    expect(matchModelInBank('gpt-6.1-sol', bank)).toBe('gpt-6-astra')
    expect(matchModelInBank('deepseek-v4.1-flash-0101', bank)).toBeNull()
  })
})
