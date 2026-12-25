// One verifier per JWT flaw. Each is correct except for its own flaw, so the JWT tool must accept
// exactly the matching forgery on it and none on `safe`.
'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { DatabaseSync } = require('node:sqlite')
const { Bounded, add, fetchText } = require('../lib')

const strong = crypto.randomBytes(32).toString('hex')
const rsa = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
})

const keyDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-keys-'))
fs.writeFileSync(path.join(keyDirectory, 'main'), strong)
const keyTable = new DatabaseSync(':memory:')
keyTable.exec(`CREATE TABLE keys (kid TEXT, secret TEXT); INSERT INTO keys VALUES ('main', '${strong}')`)

const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
const hmac = (input, secret) => crypto.createHmac('sha256', secret).update(input).digest()
const matches = (token, secret) =>
  token.alg === 'HS256' &&
  token.signature.length === 32 &&
  crypto.timingSafeEqual(token.signature, hmac(token.input, secret))
const matchesRsa = (token) => token.alg === 'RS256' && crypto.verify('sha256', token.input, rsa.publicKey, token.signature)
const matchesEc = (token, key) =>
  token.alg === 'ES256' && crypto.verify('sha256', token.input, { key, dsaEncoding: 'ieee-p1363' }, token.signature)

const seenSignatures = new Bounded()

/** `check` accepts a token; `secret` and `rs256` say how the endpoint signs its own. */
const verifiers = {
  none: {
    flaw: 'Accepts alg none',
    check: (t) => matches(t, strong) || (t.alg.toLowerCase() === 'none' && t.signature.length === 0)
  },
  stripped: {
    flaw: 'Accepts a missing signature',
    check: (t) => matches(t, strong) || (t.alg === 'HS256' && t.signature.length === 0)
  },
  cached: {
    flaw: 'Remembers good signatures and does not compare them with the claims again',
    check: (t) => {
      const signature = t.signature.toString('hex')
      if (matches(t, strong)) seenSignatures.set(signature, true)
      return seenSignatures.has(signature)
    }
  },
  confusion: {
    flaw: 'RS256 public key accepted as an HS256 secret; the key is at /lab/jwt/public.pem',
    rs256: true,
    check: (t) => matchesRsa(t) || matches(t, rsa.publicKey.trim()) || matches(t, rsa.publicKey)
  },
  weak: { flaw: 'Signed with the secret "secret"', secret: 'secret', check: (t) => matches(t, 'secret') },
  'kid-file': {
    flaw: 'kid is a file name: ../../dev/null makes the key empty',
    check: (t) => matches(t, fs.readFileSync(path.join(keyDirectory, String(t.header.kid))))
  },
  'kid-sql': {
    flaw: 'kid goes into a SQL query',
    check: (t) => matches(t, keyTable.prepare(`SELECT secret FROM keys WHERE kid = '${t.header.kid}'`).get().secret)
  },
  jwk: {
    flaw: 'Trusts the key inside the token',
    check: (t) =>
      matches(t, strong) ||
      (t.header.jwk && matchesEc(t, crypto.createPublicKey({ key: t.header.jwk, format: 'jwk' })))
  },
  jku: {
    flaw: 'Fetches keys from the address in the token',
    guarded: true,
    check: async (t) => {
      if (matches(t, strong)) return true
      const { keys } = JSON.parse(await fetchText(t.header.jku))
      const key = keys.find((k) => k.kid === t.header.kid)
      return matchesEc(t, crypto.createPublicKey({ key, format: 'jwk' }))
    }
  },
  x5u: {
    flaw: 'Fetches the certificate from the address in the token',
    guarded: true,
    check: async (t) => matches(t, strong) || matchesEc(t, new crypto.X509Certificate(await fetchText(t.header.x5u)).publicKey)
  },
  safe: { flaw: 'None', check: (t) => matches(t, strong) }
}

function parse(raw) {
  const [header, claims, signature] = raw.split('.')
  const read = (part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'))
  return {
    header: read(header),
    alg: String(read(header).alg),
    claims: read(claims),
    signature: Buffer.from(signature, 'base64url'),
    input: Buffer.from(`${header}.${claims}`)
  }
}

const accepts = async (check, raw) => {
  const token = parse(raw)
  return (await check(token)) ? token.claims : null
}

for (const [name, { flaw, rs256, secret, guarded, check }] of Object.entries(verifiers)) {
  const at = `/lab/jwt/${name}`
  add('GET', `${at}/token`, 'JWT, jwt-tool', `None: gives a token for ${at}`, (c) => {
    const alg = rs256 ? 'RS256' : 'HS256'
    const input = `${encode({ alg, typ: 'JWT', kid: 'main' })}.${encode({ sub: 'alice', role: 'customer' })}`
    const signature = rs256
      ? crypto.sign('sha256', Buffer.from(input), rsa.privateKey)
      : hmac(input, secret ?? strong)
    c.text(200, `${input}.${signature.toString('base64url')}`)
  })
  add('GET', at, 'JWT, jwt-tool', flaw, async (c) => {
    const raw = /^Bearer (.+)$/.exec(c.req.headers.authorization ?? '')?.[1]
    const claims = raw && (await accepts(check, raw).catch(() => null))
    if (claims) c.reply(200, { user: claims.sub, role: claims.role, greeting: 'You are logged in.' })
    else c.reply(401, { error: 'invalid token' })
  }, { guarded })
}

add('GET', '/lab/jwt/public.pem', 'JWT, jwt-tool', 'None: the public key of /lab/jwt/confusion', (c) =>
  c.text(200, rsa.publicKey)
)

module.exports = { encode }
