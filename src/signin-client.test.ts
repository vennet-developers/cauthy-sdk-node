// On CAUTHY_KEY, people sign in through the client Cauthy names
// (sign_in_client_id), which is not always the key's: an application can
// have its key on a system client (`pact.<link>.service`) and its people,
// and their refresh tokens, on another (`pact.<link>`). The key proves the key's client
// only; the sign-in client is public, and the code exchange carries the
// system's proof.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createCauthy } from './cauthy'
import { Browser, FakeCauthy } from './testing'

const LINK = 'acme-crm-signs-in-with-cauthy'
const SERVICE = `pact.${LINK}.service`
const SIGN_IN = `pact.${LINK}`

afterEach(() => {
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

async function app(signInClient?: string) {
  const fake = new FakeCauthy()
  const keyClient = signInClient ? SERVICE : fake.clientId
  if (signInClient) fake.signInClients.set(SERVICE, signInClient)
  vi.stubEnv('CAUTHY_KEY', await fake.issueKey(fake.issuer, { clientId: keyClient }))
  const auth = createCauthy({ fetch: fake.fetch })
  return { fake, auth, keyClient }
}

async function signIn(fake: FakeCauthy, auth: ReturnType<typeof createCauthy>, b: Browser) {
  const login = await auth.handler(b.request('/api/auth/login?return_to=/'))
  b.take(login)
  const back = new URL(fake.authorize(login.headers.get('location')!))
  const done = await auth.handler(b.request(back.pathname + back.search))
  b.take(done)
  return { login, done }
}

describe('a key whose client is not the one people sign in with', () => {
  it('sends people to Cauthy through the sign-in client, and exchanges the code as that public client with the proof', async () => {
    const { fake, auth } = await app(SIGN_IN)
    expect(await auth.ready()).toMatchObject({ client_id: SERVICE, sign_in_client_id: SIGN_IN })
    const b = new Browser('http://localhost:3000')
    const { login, done } = await signIn(fake, auth, b)
    expect(new URL(login.headers.get('location')!).searchParams.get('client_id')).toBe(SIGN_IN)
    expect(done.status).toBe(302)
    expect((await auth.getSession(b.request('/')))?.user.id).toBe('u1')

    const exchange = fake.oauthRequests.find(r => r.form.grant_type === 'authorization_code')!
    expect(exchange.form.client_id).toBe(SIGN_IN)
    expect(exchange.form.client_assertion).toBeUndefined()
    expect(exchange.form.client_secret).toBeUndefined()
    expect(exchange.headers['x-cauthy-system-token']).toMatch(/^sys-/)
    // The key still proves the key's own client.
    const cc = fake.oauthRequests.find(r => r.form.grant_type === 'client_credentials')!
    expect(cc.form.client_id).toBe(SERVICE)
    expect(cc.form.client_assertion).toBeTruthy()
  })

  it('renews and revokes through the sign-in client, which owns the refresh token', async () => {
    const { fake, auth } = await app(SIGN_IN)
    const b = new Browser('http://localhost:3000')
    await signIn(fake, auth, b)
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 3_600_000)
    const res = await auth.handler(b.request('/api/auth/session'))
    b.take(res)
    expect((await res.json()).status).toBe('authenticated')
    const refresh = fake.oauthRequests.filter(r => r.form.grant_type === 'refresh_token')
    expect(refresh).toHaveLength(1)
    expect(refresh[0].form.client_id).toBe(SIGN_IN)
    expect(refresh[0].form.client_assertion).toBeUndefined()

    const out = await auth.handler(b.request('/api/auth/logout', { method: 'POST' }))
    expect(out.status).toBe(302)
    expect(new URL(out.headers.get('location')!).searchParams.get('client_id')).toBe(SIGN_IN)
    const revoke = fake.oauthRequests.find(r => r.path === '/v1/oauth/revoke')!
    expect(revoke.form.client_id).toBe(SIGN_IN)
    expect(revoke.form.client_assertion).toBeUndefined()
    expect(fake.revoked).toHaveLength(1)
  })

  it('waits for Cauthy\'s answer before renewing outside the handler, so the refresh token is never spent on the wrong client', async () => {
    const { fake, auth } = await app(SIGN_IN)
    const b = new Browser('http://localhost:3000')
    await signIn(fake, auth, b)
    // A second process with the same key, asked by getSession before anything else.
    const again = createCauthy({ fetch: fake.fetch })
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 3_600_000)
    const headers = new Headers()
    expect((await again.getSession(b.request('/'), headers))?.user.id).toBe('u1')
    expect(fake.oauthRequests.filter(r => r.form.grant_type === 'refresh_token').map(r => r.form.client_id)).toEqual([SIGN_IN])
  })

  it('opens the account page as the sign-in client', async () => {
    const { auth } = await app(SIGN_IN)
    const res = await auth.handler(new Browser('http://localhost:3000').request('/api/auth/account'))
    expect(new URL(res.headers.get('location')!).searchParams.get('client_id')).toBe(SIGN_IN)
  })
})

describe('invitations sent by the application acting on its own', () => {
  it('name the sign-in client, whose addresses the page is on, not the key\'s system client', async () => {
    const fake = new FakeCauthy()
    fake.signInClients.set(SERVICE, SIGN_IN)
    vi.stubEnv('CAUTHY_KEY', await fake.issueKey(fake.issuer, { clientId: SERVICE }))
    const seen: { path: string; headers: Headers; body: Record<string, unknown> }[] = []
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const url = new URL(String(input))
      if (url.pathname.startsWith('/v1/organizations/') || url.pathname.startsWith('/v1/users')) {
        seen.push({ path: url.pathname, headers: new Headers(init?.headers), body: JSON.parse(String(init?.body ?? '{}')) })
        const invitation = { url: 'https://app.example.com/accept-invite?token=t', expires_at: '2026-12-04T00:00:00Z' }
        if (url.pathname.startsWith('/v1/users')) return new Response(JSON.stringify({ data: { id: 'u9', email: 'dora@acme.com', invitation } }), { status: 201 })
        return new Response(JSON.stringify({ data: { user_id: 'u9', email: 'dora@acme.com', name: '', status: 'active', role: 'reader', invited: true, invitation } }), { status: 201 })
      }
      return fake.fetch(input, init)
    }
    const auth = createCauthy({ fetch, baseURL: 'https://app.example.com', pages: { acceptInvite: '/accept-invite' } })
    await auth.system.members.add('o1', { email: 'dora@acme.com', role: 'reader', deliver: false })
    await auth.system.invite({ email: 'dora@acme.com', deliver: false })
    await auth.system.invitations.link('u9')
    await auth.system.invitations.resend('u9')
    expect(seen).toHaveLength(4)
    for (const a of seen) {
      expect(a.headers.get('x-cauthy-link-to')).toBe('https://app.example.com/accept-invite')
      expect(a.headers.get('x-cauthy-client-id')).toBe(SIGN_IN)
      expect(a.body.client_id).toBe(SIGN_IN)
    }
  })
})

describe('a key whose client is the one people sign in with', () => {
  it('is unchanged: everything goes as the key\'s client, with the assertion', async () => {
    const { fake, auth, keyClient } = await app()
    expect(await auth.ready()).toMatchObject({ client_id: keyClient, sign_in_client_id: keyClient })
    const b = new Browser('http://localhost:3000')
    const { login } = await signIn(fake, auth, b)
    expect(new URL(login.headers.get('location')!).searchParams.get('client_id')).toBe(keyClient)
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 3_600_000)
    expect((await (await auth.handler(b.request('/api/auth/session'))).json()).status).toBe('authenticated')
    for (const grant of ['authorization_code', 'refresh_token']) {
      const r = fake.oauthRequests.find(x => x.form.grant_type === grant)!
      expect(r.form.client_id).toBe(keyClient)
      expect(r.form.client_assertion).toBeTruthy()
    }
  })
})
