import { describe, expect, it, vi } from 'vitest'
import {
  isBrowserExternalProtocolExceptionAllowed,
  isBrowserPermissionExceptionAllowed,
} from './webSecurity'

vi.mock('electron', () => ({
  app: { on: vi.fn() },
  session: { fromPartition: vi.fn() },
  shell: { openExternal: vi.fn() },
}))

vi.mock('./store', () => ({
  getSettingSync: vi.fn(),
}))

describe('browser permission exceptions', () => {
  it('allows configured permissions for exact origins', () => {
    expect(isBrowserPermissionExceptionAllowed(
      [{ origins: ['https://example.com'], permissions: ['loopback-network'] }],
      ['https://example.com'],
      'loopback-network',
    )).toBe(true)
  })

  it('does not match subdomains for origin exceptions', () => {
    expect(isBrowserPermissionExceptionAllowed(
      [{ origins: ['https://example.com'], permissions: ['loopback-network'] }],
      ['https://sub.example.com'],
      'loopback-network',
    )).toBe(false)
  })

  it('does not allow loopback-network unless configured', () => {
    expect(isBrowserPermissionExceptionAllowed(
      [{ origins: ['https://example.com'], permissions: ['geolocation'] }],
      ['https://example.com'],
      'loopback-network',
    )).toBe(false)
  })
})

describe('browser external protocol exceptions', () => {
  it('allows external protocols only when configured for the exact origin', () => {
    expect(isBrowserExternalProtocolExceptionAllowed(
      [{ origins: ['https://example.com'], protocols: ['sample-auth:'] }],
      ['https://example.com'],
      'sample-auth://launch',
    )).toBe(true)

    expect(isBrowserExternalProtocolExceptionAllowed(
      [{ origins: ['https://example.com'], protocols: ['sample-auth:'] }],
      ['https://sub.example.com'],
      'sample-auth://launch',
    )).toBe(false)
  })

  it('matches configured protocol prefixes', () => {
    expect(isBrowserExternalProtocolExceptionAllowed(
      [{ origins: ['https://example.com'], protocols: ['com.example.'] }],
      ['https://example.com'],
      'com.example.auth://launch',
    )).toBe(true)
  })

  it('denies external protocols that are not configured', () => {
    expect(isBrowserExternalProtocolExceptionAllowed(
      [{ origins: ['https://example.com'], protocols: ['sample-auth:'] }],
      ['https://example.com'],
      'other-app://launch',
    )).toBe(false)
  })
})
