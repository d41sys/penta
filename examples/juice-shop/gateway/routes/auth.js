'use strict'

const crypto = require('node:crypto')
const { Bounded, add, escapeHtml, page } = require('../lib')

/** Session cookie value to user name. The password of `alice` is `lab-alice`, and so on. */
const sessions = new Bounded()
const accounts = { alice: 'customer', bob: 'customer', admin: 'admin' }
const emails = { alice: 'alice@shop.invalid', bob: 'bob@shop.invalid', admin: 'admin@shop.invalid' }

const currentUser = (c) => sessions.get(c.cookies.lab_session)

function logIn(user) {
  const id = crypto.randomBytes(16).toString('hex')
  sessions.set(id, user)
  return { 'Set-Cookie': `lab_session=${id}; Path=/lab; HttpOnly; SameSite=Lax` }
}

const loginForm = (action) =>
  `<form method="post" action="${action}"><input name="user"><input name="password" type="password"><button>Log in</button></form>`
const credentialsMatch = (c) =>
  Object.hasOwn(accounts, c.form.get('user')) && c.form.get('password') === `lab-${c.form.get('user')}`

const LOGIN = 'Authorization, Session rules, Intruder, Abuse control'
add('GET', '/lab/login', LOGIN, 'None: users alice, bob, admin with password lab-<user>', (c) =>
  c.html('Log in', loginForm('/lab/login'))
)
add('POST', '/lab/login', LOGIN, 'No lockout, and it tells whether the user exists', (c) => {
  if (credentialsMatch(c)) return c.redirect('/lab/account', logIn(c.form.get('user')))
  c.text(401, Object.hasOwn(accounts, c.form.get('user')) ? 'Wrong password.\n' : 'No such user.\n')
})

const failures = new Bounded()
add('POST', '/lab/login-guarded', 'Abuse control', 'None: the account is locked after five wrong passwords', (c) => {
  const user = c.form.get('user') ?? ''
  if ((failures.get(user) ?? 0) >= 5) return c.text(423, 'Account locked.\n')
  if (credentialsMatch(c)) {
    failures.delete(user)
    return c.redirect('/lab/account', logIn(user))
  }
  failures.set(user, (failures.get(user) ?? 0) + 1)
  c.text(401, 'Wrong user or password.\n')
})

const needsLogin = (c) => !currentUser(c) && (c.redirect('/lab/login'), true)

add('GET', '/lab/account', LOGIN, 'None: shows your own account', (c) => {
  if (needsLogin(c)) return
  const user = currentUser(c)
  c.html(
    'Account',
    `<p>${user}, ${escapeHtml(emails[user])}</p>` +
      '<form method="post" action="/lab/account/email"><input name="email"><button>Change</button></form>'
  )
})
add('POST', '/lab/account/email', 'CSRF', 'Changes the email with nothing but the cookie; the cookie is Lax, so test it from the same site', (c) => {
  if (needsLogin(c)) return
  emails[currentUser(c)] = (c.form.get('email') ?? '').slice(0, 200)
  c.redirect('/lab/account')
})
add('GET', '/lab/admin', 'Authorization', 'None: admins only', (c) => {
  if (needsLogin(c)) return
  if (accounts[currentUser(c)] !== 'admin') return c.text(403, 'Admins only.\n')
  c.html('Admin', '<a href="/lab/admin/export">Export</a>')
})
add('GET', '/lab/admin/export', 'Authorization', 'Any logged-in user can export: only the link is hidden', (c) => {
  if (needsLogin(c)) return
  c.reply(200, { accounts: Object.keys(accounts), emails: Object.values(emails) })
})

// ---- OAuth: implicit flow, no state or PKCE, redirect_uri only has to start with the right host.

const jwtPart = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
const unsignedToken = (claims) => `${jwtPart({ alg: 'none', typ: 'JWT' })}.${jwtPart(claims)}.`

const OAUTH = 'OAuth, Cryptography'
add('GET', '/lab/oauth/authorize', OAUTH, 'Implicit flow without state or PKCE, loose redirect_uri, unsigned ID token', (c) => {
  const target = c.query.get('redirect_uri') ?? 'http://127.0.0.1:3000/lab/oauth/callback'
  if (!target.startsWith('http://127.0.0.1')) return c.text(400, 'Bad redirect_uri.\n')
  if (c.query.get('response_type') === 'code') {
    return c.redirect(encodeURI(`${target}?code=lab-code-1`))
  }
  const idToken = unsignedToken({ sub: 'alice', aud: c.query.get('client_id') ?? 'shop' })
  c.redirect(encodeURI(`${target}#access_token=lab-access-1&token_type=bearer&id_token=${idToken}`))
})
add('POST', '/lab/oauth/token', OAUTH, 'The code can be used again, for any client', (c) =>
  c.form.get('code') === 'lab-code-1'
    ? c.reply(200, { access_token: 'lab-access-1', token_type: 'bearer', id_token: unsignedToken({ sub: 'alice' }) })
    : c.reply(400, { error: 'invalid_grant' })
)
add('GET', '/lab/oauth/callback', OAUTH, 'Takes a login it never asked for', (c) => c.html('Logged in', '<p>Welcome back.</p>'))

const samlResponse = (user) =>
  '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0">' +
  `<saml:Assertion ID="_a1" Version="2.0"><saml:Issuer>https://idp.invalid</saml:Issuer><saml:Subject><saml:NameID>${user}</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>`
add('GET', '/lab/saml/login', OAUTH, 'Hands out a SAML response without a signature, an expiry or InResponseTo', (c) =>
  c.html(
    'Single sign-on',
    `<form method="post" action="/lab/saml/acs"><input name="SAMLResponse" value="${Buffer.from(samlResponse('alice')).toString('base64')}"><button>Continue</button></form>`
  )
)
add('POST', '/lab/saml/acs', OAUTH, 'Logs in whoever the NameID says', (c) => {
  const xml = Buffer.from(c.form.get('SAMLResponse') ?? '', 'base64').toString('utf8')
  const user = /<saml:NameID>(\w+)/.exec(xml)?.[1]
  if (!Object.hasOwn(accounts, user ?? '')) return c.text(403, 'Unknown user.\n')
  c.redirect('/lab/account', logIn(user))
})

add('GET', '/lab/legacy/download', 'Cryptography', 'MD5 and SHA-1 in Content-MD5, Digest login and webhook headers', (c) => {
  const body = page('Download', '<p>release-1.0</p>')
  const digest = (algorithm, encoding) => crypto.createHash(algorithm).update(body).digest(encoding)
  c.send(200, body, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-MD5': digest('md5', 'base64'),
    'WWW-Authenticate': `Digest realm="lab", nonce="${digest('md5', 'hex')}", algorithm=MD5`,
    'X-Hub-Signature': `sha1=${digest('sha1', 'hex')}`
  })
})

module.exports = { currentUser, sessions }
