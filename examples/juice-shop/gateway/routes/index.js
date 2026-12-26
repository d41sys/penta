'use strict'

const fs = require('node:fs/promises')
const path = require('node:path')
const { add, escapeHtml, routes } = require('../lib')
const { token } = require('../fake')

const SAMPLES = '/lab/samples'

add('GET', '/lab', 'Crawler', 'None: goes to the index', (c) => c.redirect('/lab/'))

add('GET', '/lab/', 'Crawler', 'None: lists every route', async (c) => {
  const rows = routes.map(
    (r) =>
      `<tr><td>${escapeHtml(r.tool)}</td><td>${r.method}</td><td>` +
      (r.method === 'GET' && !r.path.includes('{')
        ? `<a href="${escapeHtml(r.path)}">${escapeHtml(r.path)}</a>`
        : escapeHtml(r.path)) +
      `</td><td>${escapeHtml(r.flaw)}</td></tr>`
  )
  const samples = (await sampleIndex()).map(
    (s) =>
      `<tr><td>${escapeHtml(s.tool)}</td><td><a href="/lab/samples/${escapeHtml(s.file)}">` +
      `${escapeHtml(s.file)}</a></td><td>${escapeHtml(s.expect)}</td></tr>`
  )
  c.html(
    'Penta lab',
    `<h2>Web</h2><table><tr><th>Tool</th><th>Method</th><th>Path</th><th>Flaw</th></tr>${rows.join('')}</table>` +
      `<h2>Files</h2><table><tr><th>Tool</th><th>File</th><th>Expect</th></tr>${samples.join('')}</table>`
  )
})

add('GET', '/lab/index.json', 'API scan', 'None: the route list as JSON', async (c) =>
  c.reply(200, {
    routes: routes.map(({ method, path, tool, flaw }) => ({ method, path, tool, flaw })),
    samples: await sampleIndex()
  })
)

async function sampleIndex() {
  const topics = await fs.readdir(`${SAMPLES}/text`)
  const lists = await Promise.all(
    ['binary', ...topics.map((topic) => `text/${topic}`)].map(async (group) => {
      const entries = JSON.parse(await fs.readFile(`${SAMPLES}/${group}/index.json`, 'utf8'))
      return entries.map((entry) => ({ ...entry, file: `${group}/${entry.file}` }))
    })
  )
  return lists.flat()
}

// A sample's own path has any number of segments, which the `{name}` syntax does not express.
add('GET', '/lab/samples/{group}/{file}', 'Files', 'None: downloads a sample', (c) => sendSample(c, c.params.file))
routes.at(-1).pattern = /^\/lab\/samples\/(?<group>text|binary)\/(?<file>.+)$/

async function sendSample(c, file) {
  const root = path.join(SAMPLES, c.params.group)
  const wanted = path.join(root, file)
  if (!wanted.startsWith(`${root}/`)) return c.text(404, 'Not found\n')
  try {
    c.send(200, await fs.readFile(wanted), {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': 'attachment'
    })
  } catch {
    c.text(404, 'Not found\n')
  }
}

/** Files that should never be published, at the root (where scanners look) and under /lab/files/. */
const exposed = {
  '.env': () => `APP_ENV=production\nDB_PASSWORD=${token(24)}\nADMIN_URL=/lab/api/admin/users\n`,
  '.git/HEAD': () => 'ref: refs/heads/main\n',
  '.git/config': () =>
    '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = https://git.invalid/shop/backend.git\n',
  'dump.sql': () => "CREATE TABLE users (id INT, email TEXT);\nINSERT INTO users VALUES (1, 'alice@shop.invalid');\n",
  'phpinfo.php': () => '<!doctype html><title>phpinfo()</title><h1>PHP Version 7.4.3</h1>',
  'server-status': () => '<!doctype html><title>Apache Status</title><h1>Apache Server Status for shop.invalid</h1>'
}
for (const [name, content] of Object.entries(exposed)) {
  for (const at of [`/${name}`, `/lab/files/${name}`]) {
    add('GET', at, 'Content discovery, ffuf, nuclei, httpx', 'A file that should not be public', (c) =>
      c.send(200, content(), {
        'Content-Type': content().startsWith('<') ? 'text/html' : 'text/plain'
      })
    )
  }
}
add('GET', '/lab/files/', 'Content discovery', 'Unlinked names below here answer; others are 404', (c) =>
  c.html('Files', '<p>Directory listing is off.</p>')
)
