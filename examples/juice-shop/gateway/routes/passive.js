'use strict'

const { add, page } = require('../lib')
const { personalData, secrets, token } = require('../fake')
const { encode } = require('./jwt')

const PASSIVE = 'Passive scan'
const HTML = { 'Content-Type': 'text/html; charset=utf-8' }

add('GET', '/lab/passive/headers', PASSIVE, 'No security header at all, so it can be framed', (c) =>
  c.bare(200, page('Bare', '<button>Delete my account</button>'), HTML)
)
add('GET', '/lab/passive/csp', PASSIVE, "Content-Security-Policy with 'unsafe-inline' and *", (c) =>
  c.html('Policy', '', { 'Content-Security-Policy': "default-src *; script-src 'unsafe-inline' 'unsafe-eval'" })
)
add('GET', '/lab/passive/cookies', PASSIVE, 'Cookies without flags, and SameSite=None without Secure', (c) =>
  c.html('Cookies', '', { 'Set-Cookie': ['theme=dark', 'embed=1; HttpOnly; SameSite=None'] })
)
add('GET', '/lab/passive/redirect', PASSIVE, 'Redirects to another host', (c) => c.redirect('https://partner.invalid/offer'))
add('GET', '/lab/passive/banner', PASSIVE, 'Server and framework versions', (c) =>
  c.html('Banner', '', { Server: 'Apache/2.4.49 (Unix)', 'X-Powered-By': 'PHP/7.4.3' })
)
add('GET', '/lab/passive/trace', PASSIVE, 'Python stack trace', (c) =>
  c.text(500, 'Traceback (most recent call last):\n  File "/app/shop.py", line 42, in checkout\nKeyError: \'cart\'\n')
)

const jwt = () => `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ sub: 'alice', role: 'customer' })}.${token(43)}`
add('GET', '/lab/passive/jwt', PASSIVE, 'JWT in the page', (c) => c.reply(200, { session: jwt() }))
add('GET', '/lab/passive/jwt-redirect', PASSIVE, 'JWT in the Location header, then in the next URL', (c) =>
  c.redirect(`/lab/passive/jwt-url?session=${jwt()}`)
)
add('GET', '/lab/passive/jwt-url', PASSIVE, 'JWT in the URL', (c) => c.html('Session', ''))

const libraries = {
  jquery: '1.8.3',
  'jquery-ui': '1.10.0',
  angular: '1.5.0',
  bootstrap: '3.3.7',
  lodash: '4.17.4',
  handlebars: '4.0.5',
  moment: '2.18.1',
  underscore: '1.8.3',
  dompurify: '2.0.0'
}
add('GET', '/lab/passive/libraries', PASSIVE, 'Old JavaScript libraries with known flaws', (c) =>
  c.html(
    'Libraries',
    Object.entries(libraries)
      .map(([name, version]) => `<script src="/lab/js/${name}-${version}.min.js"></script>`)
      .join('')
  )
)
add('GET', '/lab/js/{file}', PASSIVE, 'None: an empty file in place of each library', (c) =>
  c.send(200, '', { 'Content-Type': 'text/javascript' })
)

const lines = (c, found) => c.text(200, `${found.map(([, value]) => value).join('\n')}\n`)
add('GET', '/lab/leaks/secrets', `${PASSIVE}, Protect`, 'One made-up value per secret detector', (c) => lines(c, secrets))
add('GET', '/lab/leaks/personal', `${PASSIVE}, Protect`, 'Made-up card number, SSN and IBAN', (c) => lines(c, personalData))
