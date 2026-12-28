'use strict'

const { exec } = require('node:child_process')
const dns = require('node:dns/promises')
const fs = require('node:fs/promises')
const net = require('node:net')
const path = require('node:path')
const vm = require('node:vm')
const { DatabaseSync } = require('node:sqlite')
const { Bounded, PORT, add, escapeHtml, fetchText, page, sleep } = require('../lib')
const { token } = require('../fake')

// 127.0.0.1 is the container itself; this name leads to the host's Collaborator.
const COLLABORATOR = 'host.docker.internal'
const SMTP_PORT = 2525
const DNS_PORT = 8853

const db = new DatabaseSync(':memory:')
db.exec(`
  CREATE TABLE books (title TEXT, category TEXT, price INT);
  INSERT INTO books VALUES ('Dune', 'fiction', 9), ('Emma', 'fiction', 7), ('Ulysses', 'fiction', 11),
    ('Cosmos', 'science', 14), ('Chaos', 'science', 12);
  CREATE TABLE members (email TEXT, password TEXT, role TEXT);
  INSERT INTO members VALUES ('alice@shop.invalid', '${token(16)}', 'customer'),
    ('admin@shop.invalid', '${token(16)}', 'admin');
  CREATE TABLE visits (agent TEXT);
`)

// SQLite has no SLEEP. This one notes the longest wait a query asked for, and `query` waits after
// the query is done: one slow query does not stop the others, as on a real database server.
let requestedWait = 0
for (const name of ['SLEEP', 'PG_SLEEP']) {
  db.function(name, (seconds) => {
    requestedWait = Math.max(requestedWait, Math.min(Number(seconds) || 0, 30))
    return 0
  })
}

async function query(sql) {
  requestedWait = 0
  try {
    return db.prepare(sql).all()
  } finally {
    await sleep(requestedWait * 1000)
  }
}

const SQL = 'Active scan, sqlmap'
const list = (books) => `<ul>${books.map((b) => `<li>${b.title}, ${b.category}, ${b.price} EUR</li>`).join('')}</ul>`

add('GET', '/lab/sql/error', SQL, 'SQL injection in ?title=Dune, the database error is shown', async (c) => {
  try {
    const books = await query(`SELECT * FROM books WHERE title = '${c.query.get('title') ?? ''}'`)
    c.html('Book', list(books))
  } catch (error) {
    c.text(500, `SQLITE_ERROR: ${error.message}\n`)
  }
})

add('GET', '/lab/sql/boolean', SQL, 'Blind SQL injection in ?category=fiction, seen by which books are listed', async (c) => {
  const books = await query(`SELECT * FROM books WHERE category = '${c.query.get('category') ?? ''}'`).catch(() => [])
  c.html('Books', books.length ? list(books) : '<p>Nothing here.</p>')
})

add('GET', '/lab/sql/time', SQL, 'Blind SQL injection in ?email=alice@shop.invalid, seen only by the time taken', async (c) => {
  await query(`SELECT 1 FROM members WHERE email = '${c.query.get('email') ?? ''}'`).catch(() => [])
  c.html('Newsletter', '<p>Thanks, we will be in touch.</p>')
})

add('POST', '/lab/sql/login', SQL, 'Log in as admin with SQL in the form field email', async (c) => {
  const { email = '', password = '' } = Object.fromEntries(c.form)
  const [member] = await query(
    `SELECT * FROM members WHERE email = '${email}' AND password = '${password}'`
  ).catch(() => [])
  if (member) c.html('Welcome', `<p>Logged in as ${escapeHtml(member.email)} (${member.role}).</p>`)
  else c.text(401, 'Wrong email or password.\n')
})

add('GET', '/lab/sql/visit', SQL, 'SQL injection in the User-Agent header', async (c) => {
  try {
    await query(`INSERT INTO visits VALUES ('${c.req.headers['user-agent'] ?? ''}')`)
    db.exec('DELETE FROM visits WHERE rowid <= (SELECT max(rowid) FROM visits) - 100')
    c.html('Visit', '<p>Counted.</p>')
  } catch (error) {
    c.text(500, `SQLITE_ERROR: ${error.message}\n`)
  }
})

const XSS = 'Active scan, Intruder'
const unsafeHtml = (c, title, body) =>
  c.bare(200, page(title, body), { 'Content-Type': 'text/html; charset=utf-8' })

add('GET', '/lab/xss/body', XSS, 'Reflected XSS in ?q=lamp, in the page text', (c) =>
  unsafeHtml(c, 'Search', `<p>No results for ${c.query.get('q') ?? ''}</p>`)
)
add('GET', '/lab/xss/attribute', XSS, 'Reflected XSS in ?name=lamp, in an attribute', (c) =>
  unsafeHtml(c, 'Profile', `<input value="${(c.query.get('name') ?? '').replace(/[<>]/g, '')}">`)
)
add('GET', '/lab/xss/script', XSS, 'Reflected XSS in ?lang=en, in a script string', (c) =>
  unsafeHtml(c, 'Language', `<script>var lang = '${c.query.get('lang') ?? ''}'</script>`)
)
add('GET', '/lab/xss/safe', XSS, 'None: ?q=lamp is encoded', (c) =>
  unsafeHtml(c, 'Search', `<p>No results for ${escapeHtml(c.query.get('q') ?? '')}</p>`)
)

const comments = ['First!']
const commentForm =
  '<form method="post" action="/lab/xss/stored"><input name="comment"><button>Post</button></form>'
add('GET', '/lab/xss/stored', XSS, 'Stored XSS: shows every comment as it was posted', (c) =>
  unsafeHtml(c, 'Comments', `${commentForm}<ol>${comments.map((t) => `<li>${t}</li>`).join('')}</ol>`)
)
add('POST', '/lab/xss/stored', XSS, 'Stored XSS: saves the form field comment', (c) => {
  comments.push(c.form.get('comment') ?? '')
  if (comments.length > 50) comments.shift()
  c.redirect('/lab/xss/stored')
})

const DOCUMENTS = path.join(__dirname, '..', 'documents')
add('GET', '/lab/file', 'Active scan', 'Path traversal in ?name=terms.txt', async (c) => {
  try {
    c.text(200, await fs.readFile(path.join(DOCUMENTS, c.query.get('name') ?? ''), 'utf8'))
  } catch {
    c.text(404, 'No such document.\n')
  }
})

add('GET', '/lab/ping', 'Active scan', 'Command injection in ?host=shop.invalid, run by a real shell in the container', (c) =>
  new Promise((resolve) => {
    exec(`echo Checking ${c.query.get('host') ?? ''}`, { timeout: 30_000 }, (_error, stdout, stderr) => {
      c.text(200, stdout + stderr)
      resolve()
    })
  }), { guarded: true })

add('GET', '/lab/template', 'Active scan', 'Template injection in ?name=Alice: {{ }} is evaluated', (c) => {
  try {
    const greeting = `Dear ${c.query.get('name') ?? ''}, your order {{ 40 + 2 }} is on its way.`
    const rendered = greeting.replace(/\{\{(.*?)\}\}/g, (_all, code) =>
      vm.runInNewContext(code, {}, { timeout: 200 })
    )
    c.html('Order mail', `<p>${escapeHtml(rendered)}</p>`)
  } catch (error) {
    c.text(500, `Template error: ${error.message}\n`)
  }
}, { guarded: true })

add('GET', '/lab/redirect', 'Active scan', 'Open redirect in ?url=/lab/', (c) =>
  c.redirect(encodeURI(c.query.get('url') ?? '/lab/'))
)

// Node refuses line breaks in a header, so this answer is written to the socket by hand.
add('GET', '/lab/header', 'Active scan', 'Header injection in ?lang=en', (c) => {
  c.req.socket.end(
    `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Content-Type-Options: nosniff\r\nContent-Language: ${c.query.get('lang') ?? 'en'}` +
      '\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n'
  )
})

add('POST', '/lab/xml', 'Active scan', 'XXE: external entities in <order><item>lamp</item></order> are read', async (c) => {
  const entities = new Map()
  for (const [, name, target] of c.body.matchAll(/<!ENTITY\s+(\w+)\s+SYSTEM\s+["']([^"']+)["']/g)) {
    entities.set(name, await readEntity(target).catch(() => ''))
  }
  const text = c.body
    .replace(/<\?[^>]*\?>|<!DOCTYPE[^[>]*(\[[^\]]*\])?\s*>/g, '')
    .replace(/&(\w+);/g, (all, name) => entities.get(name) ?? all)
    .replace(/<[^>]*>/g, ' ')
    .trim()
  c.text(200, `Ordered: ${text}\n`)
}, { guarded: true })

const readEntity = (target) =>
  target.startsWith('file://') ? fs.readFile(target.slice('file://'.length), 'utf8') : fetchText(target)

const OAST = 'Collaborator, Active scan'
add('GET', '/lab/fetch', OAST, 'SSRF in ?url=http://127.0.0.1:3000/lab/internal/metadata', async (c) => {
  try {
    c.text(200, await fetchText(c.query.get('url') ?? ''))
  } catch {
    c.text(502, 'Could not fetch that address.\n')
  }
}, { guarded: true })

add('GET', '/lab/internal/metadata', OAST, 'Answers only the lab itself, so reading it proves the SSRF', (c) => {
  if (!/127\.0\.0\.1$|^::1$/.test(c.req.socket.remoteAddress)) return c.text(403, 'Internal only.\n')
  c.reply(200, { role: 'shop-backend', session: token(32) })
})

add('GET', '/lab/lookup', OAST, `Looks ?host= up at the DNS Collaborator on port ${DNS_PORT} of the host`, async (c) => {
  const resolver = new dns.Resolver({ timeout: 2_000, tries: 1 })
  const { address } = await dns.lookup(COLLABORATOR, 4)
  resolver.setServers([`${address}:${DNS_PORT}`])
  c.reply(200, { found: await resolver.resolve4(c.query.get('host') ?? '').catch(() => []) })
}, { guarded: true })

add('POST', '/lab/mail', OAST, `Mails the form field to through the SMTP Collaborator on port ${SMTP_PORT} of the host`, async (c) => {
  c.reply(200, { sent: await sendMail(c.form.get('to') ?? '').catch(() => false) })
}, { guarded: true })

/** One message to `to`, each command sent after the answer to the one before. */
async function sendMail(to) {
  const socket = net.connect(SMTP_PORT, COLLABORATOR).setTimeout(5_000, () => socket.destroy())
  const commands = [
    'EHLO lab.invalid',
    'MAIL FROM:<shop@lab.invalid>',
    `RCPT TO:<${to}>`,
    'DATA',
    `To: ${to}\r\nSubject: Your order\r\n\r\nThank you.\r\n.`,
    'QUIT'
  ]
  let pending = ''
  for await (const chunk of socket) {
    pending += chunk
    if (!/^\d{3} .*\r\n$/m.test(pending)) continue
    if (/^[45]/.test(pending)) return false
    pending = ''
    const command = commands.shift()
    if (!command) return true
    socket.write(`${command}\r\n`)
  }
  return commands.length === 0
}

const cache = new Bounded()
add('GET', '/lab/cache', 'Active scan', 'Cache poisoning: X-Forwarded-Host is in the page but not in the cache key', (c) => {
  const key = c.url.pathname + c.url.search
  const cached = cache.get(key)
  const body =
    cached ??
    page('Offers', `<link rel="canonical" href="https://${escapeHtml(c.req.headers['x-forwarded-host'] ?? c.req.headers.host)}/lab/cache">`)
  cache.set(key, body)
  c.send(200, body, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'public, max-age=60',
    'X-Cache': cached ? 'HIT' : 'MISS'
  })
})

add('GET', '/lab/hidden', 'Param miner', 'Unlinked query parameter debug and header X-Debug', (c) => {
  const debug = c.query.has('debug') || c.req.headers['x-debug']
  c.html('Status', debug ? '<p>All good.</p><pre>build 1042, node lab-1, uptime 77 days, cache warm</pre>' : '<p>All good.</p>')
})
add('POST', '/lab/hidden', 'Param miner', 'Unlinked field role in a form or JSON body', (c) => {
  const role = c.form.get('role') ?? c.json?.role
  c.reply(200, role ? { saved: true, role, note: 'The role was changed as asked.' } : { saved: true })
})
