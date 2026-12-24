import { describe, expect, it } from 'vitest'
import { isCloudflare } from './cloudflare'

describe('Cloudflare\'s addresses', () => {
  it.each(['172.64.0.0', '172.71.255.255', '104.16.0.1', '104.27.255.255', '198.41.128.0', '::ffff:172.68.10.4', '2606:4700::1111', '2a06:98c7:ffff::1'])('%s is one', (a) => {
    expect(isCloudflare(a)).toBe(true)
  })
  it.each(['172.63.255.255', '172.72.0.0', '104.28.0.0', '203.0.113.7', '2a06:98c8::1', '2606:4701::1', '::1', '', 'nope', '172.68.10', '172.68.10.400'])('%s is not', (a) => {
    expect(isCloudflare(a)).toBe(false)
  })
})
