'use strict'

const PORT = 3000
const SHOP_PORT = 3001
const MAX_BODY = 64 * 1024

/** Every lab route: `{ method, path, tool, flaw, handler }`. `{name}` in a path matches a segment. */
const routes = []

/** Sent with every answer that does not opt out, so each flaw shows up only where it belongs. */
const HARDENED = {
  'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer'
}

/**
 * Register `method path`. `tool` is the Penta tool that should find `flaw`. `guarded` routes run
 * code or send requests, so no web page may call them, not even one of the lab: its XSS would
 * lend them to another site. Tools and an address typed into the browser still work.
 */
function add(method, path, tool, flaw, handler, { guarded = false } = {}) {
  const pattern = new RegExp(`^${path.replace(/[.]/g, '\\.').replace(/\{(\w+)\}/g, '(?<$1>[^/]+)')}$`)
  routes.push({ method, path, tool, flaw, handler, guarded, pattern })
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

const escapeHtml = (text) =>
  String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)

const page = (title, body) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head>` +
  `<body><h1>${title}</h1>${body}</body></html>`

async function readBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > MAX_BODY) throw new Error('request body over 64 KiB')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}

/** The start of what `url` answers. */
async function fetchText(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(5_000) })
  const chunks = []
  let size = 0
  for await (const chunk of response.body ?? []) {
    chunks.push(chunk)
    size += chunk.length
    if (size >= MAX_BODY) break
  }
  return Buffer.concat(chunks).toString('utf8', 0, Math.min(size, MAX_BODY))
}

function parseJson(text) {
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

class Context {
  constructor(req, res, url, params, body) {
    Object.assign(this, { req, res, url, params, body })
    this.query = url.searchParams
    this.form = new URLSearchParams(body)
    this.json = parseJson(body)
    this.cookies = Object.fromEntries(
      (req.headers.cookie ?? '').split(/;\s*/).filter(Boolean).map((pair) => {
        const at = pair.indexOf('=')
        return [pair.slice(0, at), pair.slice(at + 1)]
      })
    )
  }

  /** Answer with exactly these headers. */
  bare(status, body, headers = {}) {
    this.res.writeHead(status, headers)
    this.res.end(body)
  }

  send(status, body, headers = {}) {
    this.bare(status, body, { ...HARDENED, ...headers })
  }

  html(title, body, headers = {}) {
    this.send(200, page(title, body), { 'Content-Type': 'text/html; charset=utf-8', ...headers })
  }

  text(status, body) {
    this.send(status, body, { 'Content-Type': 'text/plain; charset=utf-8' })
  }

  reply(status, value, headers = {}) {
    this.send(status, JSON.stringify(value), { 'Content-Type': 'application/json', ...headers })
  }

  redirect(location, headers = {}) {
    this.send(302, '', { Location: location, ...headers })
  }
}

const OWN_NAMES = new Set(['127.0.0.1', 'localhost', 'host.docker.internal'])

/** False for a page that pointed its own domain at this machine (DNS rebinding). */
const askedByOwnName = (req) =>
  OWN_NAMES.has((req.authority ?? req.headers.host ?? '127.0.0.1').replace(/:\d+$/, '').toLowerCase())

/** Answer `req` from the lab; false when the path is the shop's. */
async function route(req, res) {
  const url = new URL(req.url.startsWith('/') ? `http://lab${req.url}` : req.url)
  const candidates = routes.filter((r) => r.pattern.test(url.pathname))
  if (candidates.length === 0) {
    if (!url.pathname.startsWith('/lab/')) return false
    res.writeHead(404, { ...HARDENED, 'Content-Type': 'text/plain' })
    res.end('Not found\n')
    return true
  }
  const method = req.method === 'HEAD' ? 'GET' : req.method
  const found = candidates.find((r) => r.method === method)
  const context = new Context(req, res, url, {}, await readBody(req))
  if (!found) {
    context.send(405, '', { Allow: candidates.map((r) => r.method).join(', ') })
  } else if (found.guarded && (req.headers['sec-fetch-site'] ?? 'none') !== 'none') {
    context.text(403, 'Web pages may not call this route. Type its address, or send it from Repeater.\n')
  } else {
    context.params = Object.fromEntries(
      Object.entries(found.pattern.exec(url.pathname).groups ?? {}).map(([name, value]) => [
        name,
        decodeURIComponent(value)
      ])
    )
    await found.handler(context)
  }
  return true
}

/** A map that forgets its oldest entry, so a scan cannot grow the lab without bound. */
class Bounded extends Map {
  set(key, value) {
    if (this.size >= 1_000 && !this.has(key)) this.delete(this.keys().next().value)
    return super.set(key, value)
  }
}

module.exports = {
  PORT, SHOP_PORT, Bounded, add, askedByOwnName, escapeHtml, fetchText, page, route, routes, sleep
}

require('./routes/index')
require('./routes/injection')
require('./routes/api')
require('./routes/auth')
require('./routes/jwt')
require('./routes/logic')
require('./routes/passive')
require('./routes/browser')
require('./routes/llm')
