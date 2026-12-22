import { beforeEach, describe, expect, it, vi } from 'vitest'

const { get } = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/api/client', () => ({ apiClient: { get } }))

import { getAll, getAllWithCount, list } from '@/api/admin/proxies'

describe.each([
  { name: 'paginated list', load: () => list(), wrap: (items: unknown[]) => ({ items, total: items.length, pages: 1 }) },
  { name: 'account selector', load: getAll, wrap: (items: unknown[]) => items },
  { name: 'account selector with counts', load: getAllWithCount, wrap: (items: unknown[]) => items },
])('$name', ({ load, wrap }) => {
  beforeEach(() => { get.mockReset() })

  it.each(['', undefined, null, {}, { items: null }, { items: {} }])(
    'rejects an empty or malformed successful response: %j',
    async (data) => {
      get.mockResolvedValue({ data })
      await expect(load()).rejects.toThrow('Invalid proxy list response')
    },
  )

  it.each([{ items: [] }, { items: [{ id: 1, name: 'valid proxy' }] }])('preserves valid rows: %j', async ({ items }) => {
    const data = wrap(items)
    get.mockResolvedValue({ data })
    await expect(load()).resolves.toBe(data)
  })
})

describe('owner_user_id scoping parameters', () => {
  beforeEach(() => { get.mockReset() })

  it('forwards owner_user_id on list, getAll, and getAllWithCount when provided', async () => {
    get.mockResolvedValueOnce({ data: { items: [], total: 0, pages: 1 } })
    await list(1, 20, { owner_user_id: '1' })
    expect(get).toHaveBeenLastCalledWith('/admin/proxies', {
      params: { page: 1, page_size: 20, owner_user_id: '1' },
      signal: undefined,
    })

    get.mockResolvedValueOnce({ data: [] })
    await getAll('1')
    expect(get).toHaveBeenLastCalledWith('/admin/proxies/all', {
      params: { owner_user_id: '1' },
    })

    get.mockResolvedValueOnce({ data: [] })
    await getAll()
    expect(get).toHaveBeenLastCalledWith('/admin/proxies/all')

    get.mockResolvedValueOnce({ data: [] })
    await getAllWithCount('1')
    expect(get).toHaveBeenLastCalledWith('/admin/proxies/all', {
      params: { with_count: 'true', owner_user_id: '1' },
    })

    get.mockResolvedValueOnce({ data: [] })
    await getAllWithCount()
    expect(get).toHaveBeenLastCalledWith('/admin/proxies/all', {
      params: { with_count: 'true' },
    })
  })
})
