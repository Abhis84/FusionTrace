import { describe, expect, it } from 'vitest'
import { ApiError } from '../api'
import { cn, formatDate, formatDateTime } from '../components/utils'

describe('FusionTrace frontend utilities & contracts', () => {
  it('constructs ApiError with HTTP status preserved', () => {
    const err = new ApiError('Access denied', 403)
    expect(err.name).toBe('ApiError')
    expect(err.status).toBe(403)
    expect(err.message).toBe('Access denied')
  })

  it('merges class names cleanly without falsy leaks', () => {
    expect(cn('ft-card', false && 'hidden', undefined, 'metric-card')).toBe('ft-card metric-card')
  })

  it('formats dates and handles null gracefully', () => {
    expect(formatDate(null)).toBe('—')
    expect(formatDate('2026-12-27T12:00:00Z')).not.toBe('—')
    expect(formatDateTime('2026-12-27T12:00:00Z')).not.toBe('—')
  })
})
