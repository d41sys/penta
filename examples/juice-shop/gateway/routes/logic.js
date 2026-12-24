'use strict'

const crypto = require('node:crypto')
const { Bounded, add, escapeHtml, page, sleep } = require('../lib')

// ---- Race: a voucher is for one use. The check and the write are 50 ms apart in the open one.

const RACE = 'Race, Abuse control'
const used = new Bounded()
add('POST', '/lab/voucher', RACE, 'Single-use voucher that can be used twice at the same time (form field code)', async (c) => {
  const code = c.form.get('code') ?? ''
  if (used.has(code)) return c.reply(409, { error: 'already used' })
  await sleep(50)
  used.set(code, true)
  c.reply(200, { discount: 10 })
})
add('POST', '/lab/voucher-safe', RACE, 'None: check and write are one step', async (c) => {
  const code = `safe:${c.form.get('code') ?? ''}`
  const first = !used.has(code)
  used.set(code, true)
  await sleep(50)
  c.reply(first ? 200 : 409, first ? { discount: 10 } : { error: 'already used' })
})

const TRANSFER = 'Abuse control'
add('POST', '/lab/transfer', TRANSFER, 'The same transfer can be sent again and again', (c) => c.reply(200, { sent: true }))
add('POST', '/lab/transfer-safe', TRANSFER, 'None: a repeated body is refused with 403', (c) => {
  const key = `transfer:${crypto.createHash('sha256').update(c.body).digest('hex')}`
  if (used.has(key)) return c.reply(403, { error: 'duplicate transfer' })
  used.set(key, true)
  c.reply(200, { sent: true })
})

// ---- Step skipping: the last step trusts that the earlier ones happened.

const FLOW = 'Workflow step skip'
const carts = new Bounded()
const cart = (c) => c.form.get('cart') ?? 'default'
add('POST', '/lab/checkout/start', FLOW, 'Step 1 (form field cart)', (c) => {
  carts.set(cart(c), 'started')
  c.reply(200, { cart: cart(c), next: '/lab/checkout/pay' })
})
add('POST', '/lab/checkout/pay', FLOW, 'Step 2', (c) => {
  if (!carts.has(cart(c))) return c.reply(409, { error: 'start first' })
  carts.set(cart(c), 'paid')
  c.reply(200, { cart: cart(c), next: '/lab/checkout/ship' })
})
add('POST', '/lab/checkout/ship', FLOW, 'Step 3 ships without a payment', (c) => c.reply(200, { cart: cart(c), shipped: true }))
add('POST', '/lab/checkout/ship-safe', FLOW, 'None: ships only a paid cart', (c) =>
  carts.get(cart(c)) === 'paid' ? c.reply(200, { shipped: true }) : c.reply(409, { error: 'pay first' })
)

// ---- Rate limits.

const LIMIT = 'Abuse control, Intruder'
const recent = new Bounded()
add('GET', '/lab/limit/open', LIMIT, 'No rate limit', (c) => c.reply(200, { ok: true }))
add('GET', '/lab/limit/guarded', LIMIT, 'None: 429 after ten requests in ten seconds with the same ?client=', (c) => {
  const now = Date.now()
  const client = c.query.get('client') ?? ''
  const seen = (recent.get(client) ?? []).filter((at) => now - at < 10_000)
  if (seen.length >= 10) return c.reply(429, { error: 'too many requests' }, { 'Retry-After': '1' })
  recent.set(client, [...seen, now])
  c.reply(200, { ok: true })
})

// ---- Tokens for the sequencer.

let counter = 104_200
const tokenRoute = (name, flaw, make) =>
  add('GET', `/lab/token/${name}`, 'Sequencer', flaw, (c) =>
    c.reply(200, { ok: true }, { 'Set-Cookie': `visit=${make()}; Path=/lab; HttpOnly; Secure; SameSite=Strict` })
  )
tokenRoute('weak', 'The visit cookie is a counter', () => `v-${String(++counter).padStart(10, '0')}`)
tokenRoute('strong', 'None: 128 random bits', () => crypto.randomBytes(16).toString('hex'))

// ---- Privacy: erasure, and tracking before consent.

const DSAR = 'Data erasure check'
const people = new Bounded()
const backups = new Bounded()
add('POST', '/lab/privacy/people', DSAR, 'Creates a person from the form fields name and email', (c) => {
  const name = c.form.get('name') ?? ''
  people.set(name, { name, email: c.form.get('email') })
  backups.set(name, people.get(name))
  c.reply(201, people.get(name))
})
add('GET', '/lab/privacy/people/{name}', DSAR, 'None: the record itself', (c) => record(c, people))
add('GET', '/lab/privacy/backup/{name}', DSAR, 'The copy that a plain DELETE leaves behind', (c) => record(c, backups))
add('DELETE', '/lab/privacy/people/{name}', DSAR, 'Says erased but keeps the backup; ?everywhere=1 erases both', (c) => {
  people.delete(c.params.name)
  if (c.query.has('everywhere')) backups.delete(c.params.name)
  c.reply(200, { erased: true })
})
const record = (c, from) => {
  const found = from.get(c.params.name)
  c.reply(found ? 200 : 404, found ?? { error: 'not found' })
}

add('GET', '/lab/privacy/shop', 'Pre-consent audit, playwright', 'Tracking cookies, a fingerprint and personal data are sent before the banner is answered', (c) => {
  const beacons = [
    '/lab/privacy/collect?event=page_view&email=alice@shop.invalid',
    '/lab/privacy/collect?zip=10115&dob=1990-04-01&gender=f'
  ]
  const script =
    `for (const url of ${JSON.stringify(beacons)}) fetch(url);` +
    "fetch('/lab/privacy/collect', { method: 'POST', body: JSON.stringify({ canvasHash: 'c1', webglHash: 'w1', audioHash: 'a1', screen: [screen.width, screen.height], fonts: 212 }) })"
  c.bare(200, page('Shop', `<p>We value your privacy. <button>Accept</button> <button>Reject</button></p><script>${escapeScript(script)}</script>`), {
    'Content-Type': 'text/html; charset=utf-8',
    'Set-Cookie': ['_ga=GA1.1.1042.1; Path=/lab; Max-Age=63072000', '_fbp=fb.1.1042.1; Path=/lab; Max-Age=7776000']
  })
})
const escapeScript = (text) => text.replaceAll('</', '<\\/')

const collect = (c) => c.bare(204, '', { 'X-Received': escapeHtml(c.url.search.length + c.body.length) })
add('GET', '/lab/privacy/collect', 'Pre-consent audit', 'Takes tracking data in the URL', collect)
add('POST', '/lab/privacy/collect', 'Pre-consent audit', 'Takes a device fingerprint', collect)
