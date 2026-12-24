/**
 * https://www.cloudflare.com/ips-v4 and /ips-v6, read 2026-12-23. A range
 * missing here only means the visitor's header is not read on requests that
 * come through it.
 */
const V4 = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
]
/** All of them fit in an address's first 32 bits. */
const V6 = [
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
]

/** An IPv4 address as a number, or null. */
function v4(address: string): number | null {
  const parts = address.split('.')
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) < 256)) return null
  return parts.reduce((n, p) => n * 256 + Number(p), 0)
}

/** The first 32 bits of an IPv6 address as a number, or null. */
function v6(address: string): number | null {
  const m = /^([0-9a-f]{1,4}):([0-9a-f]{0,4}):[0-9a-f:]*$/i.exec(address)
  return m ? parseInt(m[1], 16) * 65536 + parseInt(m[2] || '0', 16) : null
}

const within = (read: (a: string) => number | null, ranges: string[]) => {
  const list = ranges.map((r) => {
    const [base, bits] = r.split('/')
    return [read(base) as number, 2 ** (32 - Number(bits))]
  })
  return (address: string): boolean => {
    const n = read(address)
    return n !== null && list.some(([base, size]) => n >= base && n < base + size)
  }
}
const in4 = within(v4, V4)
const in6 = within(v6, V6)

/** Whether an address is one of Cloudflare's. */
export function isCloudflare(address: string): boolean {
  const a = address.replace(/^::ffff:(?=\d+\.)/i, '')
  return a.includes('.') ? in4(a) : in6(a)
}
