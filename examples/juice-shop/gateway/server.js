// The lab's front door: answers /lab/ itself and hands everything else to the unmodified
// Juice Shop, which runs as a child process on a port that is not published.
'use strict'

const http = require('node:http')
const http2 = require('node:http2')
const net = require('node:net')
const { spawn } = require('node:child_process')
const { SHOP_PORT, PORT, askedByOwnName, route } = require('./lib')
const { smuggle } = require('./smuggle')
const { tlsProfiles } = require('./tls')
const { upgrade } = require('./websocket')

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'upgrade'])

/** `raw` (flat name/value list) without the headers that only concern one connection. */
function endToEnd(raw, http2Client = false) {
  const kept = []
  for (let i = 0; i < raw.length; i += 2) {
    const name = raw[i].toLowerCase()
    if (HOP_BY_HOP.has(name) || name.startsWith(':')) continue
    if (http2Client && name === 'transfer-encoding') continue
    kept.push(raw[i], raw[i + 1])
  }
  return kept
}

function forward(req, res) {
  const headers = endToEnd(req.rawHeaders)
  const overHttp2 = req.httpVersionMajor === 2
  if (overHttp2) headers.push('Host', req.authority)
  const upstream = http.request(
    { host: '127.0.0.1', port: SHOP_PORT, method: req.method, path: req.url, headers, agent: false },
    (answer) => {
      const list = endToEnd(answer.rawHeaders, overHttp2)
      if (overHttp2) {
        for (let i = 0; i < list.length; i += 2) res.appendHeader(list[i], list[i + 1])
        res.writeHead(answer.statusCode)
      } else {
        res.writeHead(answer.statusCode, answer.statusMessage, list)
      }
      answer.pipe(res)
    }
  )
  upstream.on('error', () => {
    if (res.headersSent) return res.destroy()
    res.writeHead(502, { 'Content-Type': 'text/plain' })
    res.end('Juice Shop is not up yet.\n')
  })
  res.on('close', () => upstream.destroy())
  req.pipe(upstream)
}

function handle(req, res) {
  if (!askedByOwnName(req)) {
    res.writeHead(421, { 'Content-Type': 'text/plain' })
    return res.end('The lab answers to 127.0.0.1 and localhost only.\n')
  }
  route(req, res).then(
    (answered) => answered || forward(req, res),
    (error) => {
      console.error(req.method, req.url, error)
      if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain' })
      res.end()
    }
  )
}

function tunnelUpgrade(req, socket, head) {
  const shop = net.connect(SHOP_PORT, '127.0.0.1', () => {
    let request = `${req.method} ${req.url} HTTP/1.1\r\n`
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      request += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`
    }
    shop.write(`${request}\r\n`, 'latin1')
    shop.write(head)
    shop.pipe(socket).pipe(shop)
  })
  shop.on('error', () => socket.destroy())
  socket.on('error', () => shop.destroy())
}

const web = http.createServer(handle)
web.on('upgrade', (req, socket, head) => {
  if (!askedByOwnName(req)) return socket.destroy()
  if (!upgrade(req, socket, head)) tunnelUpgrade(req, socket, head)
})

// Node refuses the ambiguous messages request smuggling is made of, so a connection that opens
// on a /lab/smuggle/ path is read by the two hand-written parsers in smuggle.js instead.
net
  .createServer((socket) => {
    socket.on('error', () => socket.destroy())
    socket.once('data', (first) => {
      if (smuggle(socket, first)) return
      socket.pause()
      socket.unshift(first)
      web.emit('connection', socket)
      socket.resume()
    })
  })
  .listen(PORT)

for (const { port, options } of tlsProfiles()) {
  http2.createSecureServer({ ...options, allowHTTP1: true }, handle).listen(port)
}

// A template scan (nuclei) fills the 512 MB Node would give the shop here.
const shop = spawn(process.execPath, ['--max-old-space-size=1536', '/juice-shop/build/app.js'], {
  cwd: '/juice-shop',
  env: { ...process.env, PORT: String(SHOP_PORT) },
  stdio: 'inherit'
})
shop.on('exit', (code) => process.exit(code ?? 1))
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => shop.kill(signal))
