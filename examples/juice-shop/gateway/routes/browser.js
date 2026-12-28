'use strict'

const zlib = require('node:zlib')
const { add, page } = require('../lib')

const HTML = { 'Content-Type': 'text/html; charset=utf-8' }
const BROWSER = 'Browser crawl, playwright'

add('GET', '/lab/dom', BROWSER, 'DOM XSS from #hash, ?name= and window messages', (c) =>
  c.bare(
    200,
    page(
      'Greeting',
      `<div id="hash"></div><div id="name"></div><div id="message"></div><script>
const put = (id, text) => { document.getElementById(id).innerHTML = text }
put('hash', decodeURIComponent(location.hash.slice(1)))
put('name', new URLSearchParams(location.search).get('name') || 'guest')
addEventListener('message', (event) => put('message', event.data))
</script>`
    ),
    HTML
  )
)

add('GET', '/lab/app', `${BROWSER}, Crawler`, 'Links, a form and requests that only a browser sees', (c) =>
  c.bare(
    200,
    page(
      'App',
      `<nav id="nav"></nav><a href="#/settings">Settings</a>
<button onclick="fetch('/lab/api/v1/orders?id=1')">Orders</button><script>
fetch('/lab/api/admin/users')
fetch('/lab/hidden', { method: 'POST', body: JSON.stringify({ name: 'lamp' }), headers: { 'Content-Type': 'application/json' } })
document.getElementById('nav').innerHTML = '<a href="/lab/app/late">Late</a><form action="/lab/app/late"><input name="note"></form>'
</script>`
    ),
    HTML
  )
)
add('GET', '/lab/app/late', BROWSER, 'None: linked only from script', (c) => c.html('Late', '<p>Found.</p>'))

add('GET', '/lab/events', 'Proxy', 'None: a stream of three server-sent events', (c) => {
  c.res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' })
  let sent = 0
  const timer = setInterval(() => {
    c.res.write(`data: {"price":${100 + sent}}\n\n`)
    if (++sent === 3) c.res.end()
  }, 200)
  c.res.on('close', () => clearInterval(timer))
})

const encodings = { gzip: zlib.gzipSync, br: zlib.brotliCompressSync, deflate: zlib.deflateSync }
for (const [name, compress] of Object.entries(encodings)) {
  add('GET', `/lab/encoded/${name}`, 'Proxy, Decoder', `None: a ${name} body`, (c) =>
    c.send(200, compress(JSON.stringify({ encoding: name, note: 'lab '.repeat(50) })), {
      'Content-Type': 'application/json',
      'Content-Encoding': name
    })
  )
}
