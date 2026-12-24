// Two HTTP parsers in a row that disagree on where a message ends. The front one cuts the byte
// stream into requests; the back one reads the forwarded bytes with its own rule and keeps what
// is left over as the start of the next request.
'use strict'

const http = require('node:http')
const { add, SHOP_PORT } = require('./lib')

/** Which length header each side believes when a request has both. */
const VARIANTS = {
  'cl-te': { front: 'length', back: 'chunked', flaw: 'The front reads Content-Length, the back Transfer-Encoding' },
  'te-cl': { front: 'chunked', back: 'length', flaw: 'The front reads Transfer-Encoding, the back Content-Length' },
  'cl-0': { front: 'strict', back: 'none', flaw: 'The back ignores the body of a POST' },
  safe: { front: 'strict', back: 'strict', flaw: 'None: a request with both lengths is refused' }
}

// Only the first request of a connection reaches the parsers below; these answer a later one.
const newConnection = (c) => c.text(421, 'Open a new connection for this path.\n')
for (const [name, { flaw }] of Object.entries(VARIANTS)) {
  add('POST', `/lab/smuggle/${name}`, 'Desync scan', flaw, newConnection)
}
add('GET', '/lab/smuggle/admin', 'Desync scan', 'Refused by the front; reached by a request smuggled past it', newConnection)

/** Bytes a connection may leave unread before it is closed. */
const MAX_PENDING = 256 * 1024

class BadRequest extends Error {}

/** End of a chunked body starting at `at`, or -1 while incomplete. */
function chunkedEnd(buffer, at) {
  for (;;) {
    const lineEnd = buffer.indexOf('\r\n', at)
    const sizeText = buffer.toString('latin1', at, lineEnd < 0 ? buffer.length : lineEnd)
    if (!/^[0-9a-f]*$/i.test(sizeText)) throw new BadRequest()
    if (lineEnd < 0) return -1
    if (!sizeText) throw new BadRequest()
    const size = parseInt(sizeText, 16)
    const next = lineEnd + 2 + size + 2
    if (buffer.length < next) return -1
    if (size === 0) return next
    at = next
  }
}

/** The first complete request in `buffer` read with `rule`, or null while incomplete. */
function takeRequest(buffer, rule) {
  const headEnd = buffer.indexOf('\r\n\r\n')
  if (headEnd < 0) return null
  const [line, ...fields] = buffer.toString('latin1', 0, headEnd).split('\r\n')
  const [method, path] = line.split(' ')
  const field = (name) =>
    fields.find((f) => f.toLowerCase().startsWith(`${name}:`))?.slice(name.length + 1).trim()
  const length = Number(field('content-length') ?? 0)
  const chunked = field('transfer-encoding')?.toLowerCase() === 'chunked'
  if (!path || !Number.isSafeInteger(length) || length < 0) throw new BadRequest()
  if (rule === 'strict' && chunked && field('content-length') !== undefined) throw new BadRequest()

  const start = headEnd + 4
  let end = start + length
  if (rule === 'none' && method === 'POST') end = start
  else if (chunked && (rule !== 'length' || field('content-length') === undefined)) {
    end = chunkedEnd(buffer, start)
  }
  if (end < 0 || end > buffer.length) return null
  return { method, path, bytes: buffer.subarray(0, end), rest: buffer.subarray(end) }
}

const REASONS = { 200: 'OK', 302: 'Found', 400: 'Bad Request', 403: 'Forbidden' }

function answer(socket, status, body, location) {
  const extra = location ? `Location: ${location}\r\n` : ''
  socket.write(
    `HTTP/1.1 ${status} ${REASONS[status] ?? 'Answer'}\r\nContent-Type: text/plain\r\n${extra}` +
      `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`
  )
}

/** The back-end: serves the smuggling paths and passes any other path to the shop. */
function serve(socket, { method, path }) {
  if (path.startsWith('/lab/smuggle/admin')) {
    answer(socket, 200, 'Back-end admin page: the front refuses this path.\n')
  } else if (path.startsWith('/lab/smuggle/')) {
    if (method === 'POST') answer(socket, 200, 'Saved.\n')
    else answer(socket, 302, '', '/lab/')
  } else {
    return new Promise((resolve) => {
      http
        .get({ host: '127.0.0.1', port: SHOP_PORT, path, agent: false }, (shop) => {
          shop.resume()
          shop.on('end', () => {
            answer(socket, shop.statusCode, `The shop answered ${method} ${path}\n`)
            resolve()
          })
        })
        .on('error', () => {
          socket.destroy()
          resolve()
        })
    })
  }
}

/** Take over `socket` when its first bytes ask for a smuggling path. */
function smuggle(socket, first) {
  const name = /^[A-Z]+ \/lab\/smuggle\/([a-z0-9-]+)/.exec(first.toString('latin1', 0, 64))?.[1]
  if (!name) return false
  const variant = VARIANTS[name]
  if (!variant) {
    answer(socket, 403, 'The front refuses this path.\n')
    socket.end()
    return true
  }
  let front = Buffer.alloc(0)
  let back = Buffer.alloc(0)
  let turn = Promise.resolve()

  const read = async (data) => {
    front = Buffer.concat([front, data])
    for (let next; (next = takeRequest(front, variant.front)); front = next.rest) {
      if (next.path.startsWith('/lab/smuggle/admin')) {
        answer(socket, 403, 'The front refuses this path.\n')
        continue
      }
      back = Buffer.concat([back, next.bytes])
    }
    if (front.length + back.length > MAX_PENDING) return socket.destroy()
    for (let next; (next = takeRequest(back, variant.back)); back = next.rest) {
      await serve(socket, next)
    }
  }
  const onData = (data) => {
    turn = turn.then(() => read(data)).catch(() => {
      answer(socket, 400, 'Bad request.\n')
      socket.end()
    })
  }
  // An unanswered probe must hang, but not for ever.
  socket.setTimeout(30_000, () => socket.destroy())
  socket.on('data', onData)
  onData(first)
  return true
}

module.exports = { smuggle }
