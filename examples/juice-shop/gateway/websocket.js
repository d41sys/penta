'use strict'

const { WebSocketServer } = require('/juice-shop/node_modules/ws')
const { add } = require('./lib')
const { sessions } = require('./routes/auth')

const server = new WebSocketServer({
  noServer: true,
  maxPayload: 1024 * 1024,
  perMessageDeflate: { threshold: 0 }
})

/** Socket handlers by path; `origin: true` paths check the Origin header first. */
const endpoints = {
  '/lab/ws/support': { open: support },
  '/lab/ws/export': { open: (socket) => socket.send('0'.repeat(200_000)) },
  '/lab/ws/safe': { origin: true, open: (socket) => socket.on('message', () => socket.send('ok')) }
}

function support(socket, req) {
  const token = /lab_session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
  const user = sessions.get(token) ?? 'guest'
  socket.send(JSON.stringify({ type: 'hello', user, passwordHash: 'x'.repeat(32), resetToken: 'reset-1042' }))
  socket.on('message', (data) => {
    const text = data.toString()
    if (text.startsWith('{')) {
      try {
        socket.send(JSON.stringify({ type: 'echo', user, message: JSON.parse(text).message }))
      } catch {
        socket.send('Traceback (most recent call last):\n  File "support.py", line 42, in on_message')
      }
    } else {
      socket.send(`<b>${user}</b>: ${text}`)
    }
  })
}

/** Accept the upgrade when it is for a lab socket; false when it is the shop's. */
function upgrade(req, socket, head) {
  const path = req.url.split('?')[0]
  if (!path.startsWith('/lab/')) return false
  socket.on('error', () => socket.destroy())
  const endpoint = endpoints[path]
  const sameOrigin = req.headers.origin === `http://${req.headers.host}`
  if (!endpoint || (endpoint.origin && !sameOrigin)) {
    socket.end(`HTTP/1.1 ${endpoint ? 403 : 404} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`)
    return true
  }
  server.handleUpgrade(req, socket, head, (client) => {
    client.on('error', () => client.terminate())
    endpoint.open(client, req)
  })
  return true
}

const needsUpgrade = (c) => c.send(426, '', { Upgrade: 'websocket' })
add('GET', '/lab/ws/support', 'WebSockets', 'Cookie session without an Origin check, token in the query, secrets and a stack trace in frames, stored HTML', needsUpgrade)
add('GET', '/lab/ws/export', 'WebSockets', 'permessage-deflate without a window limit and a frame that inflates 200 times', needsUpgrade)
add('GET', '/lab/ws/safe', 'WebSockets', 'None: refuses other origins', needsUpgrade)

module.exports = { upgrade }
