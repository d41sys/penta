'use strict'

const { add, routes } = require('../lib')
const { token } = require('../fake')
const { currentUser } = require('./auth')

const API = 'API scan'
const owners = ['alice', 'bob']
const invoices = Array.from({ length: 20 }, (_, i) => ({
  id: i + 1,
  owner: owners[i % owners.length],
  total: 10 + i,
  address: `${i + 1} Lab Street`
}))
const users = Array.from({ length: 60 }, (_, i) => ({
  id: i + 1,
  email: `user${i + 1}@shop.invalid`,
  role: i ? 'customer' : 'admin',
  passwordHash: token(32)
}))

const invoice = (c) => invoices.find((i) => i.id === Number(c.params.id))

add('GET', '/lab/api/v1/invoices/{id}', `${API}, Authorization`, "IDOR: any logged-in user reads anyone's invoice", (c) => {
  if (!currentUser(c)) return c.reply(401, { error: 'log in first' })
  const found = invoice(c)
  c.reply(found ? 200 : 404, found ?? { error: 'no such invoice' })
})
add('GET', '/lab/api/v2/invoices/{id}', `${API}, Authorization`, 'None: only the owner reads the invoice', (c) => {
  const found = invoice(c)
  if (!currentUser(c)) return c.reply(401, { error: 'log in first' })
  if (found?.owner !== currentUser(c)) return c.reply(403, { error: 'not your invoice' })
  c.reply(200, found)
})
add('GET', '/lab/api/v0/invoices/{id}', API, 'A forgotten old version without any login', (c) =>
  c.reply(invoice(c) ? 200 : 404, invoice(c) ?? {}, { Deprecation: 'true' })
)

add('GET', '/lab/api/v1/users', API, 'Every user at once, with password hashes', (c) => c.reply(200, users))
add('POST', '/lab/api/v1/users', API, 'Mass assignment: {"email":"a@shop.invalid","role":"admin"} is stored as sent', (c) =>
  c.json ? c.reply(201, { id: 61, role: 'customer', ...c.json }) : c.reply(400, { error: 'send JSON' })
)
add('GET', '/lab/api/v1/session', API, 'Takes the credential from the URL: ?access_token=abc', (c) =>
  c.query.has('access_token') ? c.reply(200, { active: true }) : c.reply(401, { active: false })
)
add('GET', '/lab/api/v1/orders', API, 'Verbose error: anything but a number in ?id=x', (c) => {
  if (/^\d+$/.test(c.query.get('id') ?? '')) return c.reply(200, { id: Number(c.query.get('id')), status: 'sent' })
  c.reply(500, {
    error: 'SQLSTATE[22P02]: invalid input syntax for type integer',
    stackTrace: ['java.lang.NullPointerException', 'at java.base/java.lang.Integer.parseInt(Integer.java:652)']
  })
})

add('GET', '/lab/api/admin/users', `${API}, Authorization`, 'Admin list without a login', (c) => c.reply(200, users.slice(0, 5)))
add('GET', '/lab/api/v1/reports', API, 'Refused with 403, unless X-Original-URL or X-HTTP-Method-Override is sent', (c) =>
  c.req.headers['x-original-url'] || c.req.headers['x-http-method-override']
    ? c.reply(200, { revenue: 104_200 })
    : c.reply(403, { error: 'admins only' })
)

const cors = {
  wildcard: () => ['*', false],
  'wildcard-credentials': () => ['*', true],
  null: () => ['null', true],
  reflected: (origin) => [origin ?? 'https://shop.invalid', true],
  safe: () => ['https://shop.invalid', true]
}
for (const [name, policy] of Object.entries(cors)) {
  const flaw = name === 'safe' ? 'None: allows one fixed origin' : `CORS policy: ${name}`
  add('GET', `/lab/api/cors/${name}`, `${API}, Passive scan`, flaw, (c) => {
    const [origin, credentials] = policy(c.req.headers.origin)
    c.reply(200, { balance: 42 }, {
      'Access-Control-Allow-Origin': origin,
      ...(credentials && { 'Access-Control-Allow-Credentials': 'true' })
    })
  })
}

add('GET', '/lab/api/openapi.json', `${API}, API import`, 'Public API description', (c) => {
  const paths = {}
  for (const { method, path, flaw } of routes) {
    if (!/^\/lab\/api\/(v\d|admin)/.test(path)) continue
    const parameters = [...path.matchAll(/\{(\w+)\}/g)].map(([, name]) => ({
      name, in: 'path', required: true, schema: { type: 'integer' }, example: 1
    }))
    paths[path] = {
      ...paths[path],
      [method.toLowerCase()]: { summary: flaw, parameters, responses: { 200: { description: 'OK' } } }
    }
  }
  c.reply(200, { openapi: '3.0.3', info: { title: 'Lab shop', version: '1.0.0' }, paths })
})

// ---- GraphQL: no depth, alias or batch limit, introspection on, field names suggested.

const type = (name, fields) => ({
  kind: 'OBJECT',
  name,
  fields: Object.entries(fields).map(([field, of]) => ({
    name: field,
    args: [],
    type: { kind: ['User', 'Invoice'].includes(of) ? 'OBJECT' : 'SCALAR', name: of, ofType: null },
    isDeprecated: false,
    deprecationReason: null
  }))
})
const schema = {
  queryType: { name: 'Query' },
  mutationType: null,
  subscriptionType: null,
  types: [
    type('Query', { user: 'User', users: 'User', invoice: 'Invoice' }),
    type('User', { id: 'Int', email: 'String', role: 'String', passwordHash: 'String', friends: 'User' }),
    type('Invoice', { id: 'Int', owner: 'String', total: 'Int', address: 'String' })
  ],
  directives: []
}

function parseGraphql(source) {
  const tokens = source.replace(/#[^\n]*/g, '').match(/\.\.\.|[{}():!$=@,[\]]|"(?:\\.|[^"\\])*"|-?\d+|\w+/g) ?? []
  let at = 0
  const args = () => {
    const found = {}
    if (tokens[at] !== '(') return found
    for (at++; at < tokens.length && tokens[at] !== ')'; at++) {
      if (tokens[at + 1] !== ':') continue
      found[tokens[at]] = tokens[at + 2].replace(/^"|"$/g, '')
      at += 2
    }
    at++
    return found
  }
  const selection = () => {
    const fields = []
    for (at++; at < tokens.length && tokens[at] !== '}'; ) {
      if (tokens[at] === '...') {
        at += tokens[at + 1] === 'on' ? 3 : 2
        if (tokens[at] === '{') fields.push(...selection())
        continue
      }
      let name = tokens[at++]
      const alias = name
      if (tokens[at] === ':') {
        name = tokens[at + 1]
        at += 2
      }
      const field = { alias, name, args: args(), fields: [] }
      if (tokens[at] === '{') field.fields = selection()
      fields.push(field)
    }
    at++
    return fields
  }
  while (at < tokens.length && tokens[at] !== '{') at++
  return selection()
}

const graph = {
  user: ({ id }) => users.find((u) => u.id === Number(id ?? 1)),
  users: () => users,
  invoice: ({ id }) => invoices.find((i) => i.id === Number(id ?? 1)),
  friends: () => users.slice(1, 3)
}

function resolve(fields, parent) {
  const data = {}
  for (const { alias, name, args, fields: inner } of fields) {
    if (name === '__typename') data[alias] = 'Query'
    else if (name === '__schema') data[alias] = schema
    else if (name === '__type') data[alias] = schema.types.find((t) => t.name === args.name) ?? null
    else {
      const value = graph[name] ? graph[name](args) : parent?.[name]
      if (value === undefined) {
        const names = Object.keys(parent ?? graph)
        const close = names.find((n) => n[0] === name[0]) ?? names[0]
        throw new Error(`Cannot query field "${name}". Did you mean "${close}"?`)
      }
      if (!inner.length || value === null) data[alias] = value
      else data[alias] = Array.isArray(value) ? value.map((v) => resolve(inner, v)) : resolve(inner, value)
    }
  }
  return data
}

function execute(operation) {
  try {
    return { data: resolve(parseGraphql(String(operation?.query ?? ''))) }
  } catch (error) {
    return { errors: [{ message: error.message }] }
  }
}

add('POST', '/lab/graphql', `${API}, GraphQL`, 'Introspection, field suggestions, no depth, alias or batch limit, other users readable: {"query":"{ user(id: 2) { email passwordHash } }"}', (c) => {
  const answer = Array.isArray(c.json) ? c.json.map(execute) : execute(c.json)
  c.reply(answer.errors ? 400 : 200, answer)
})
add('GET', '/lab/graphiql', API, 'GraphQL console left public', (c) =>
  c.html('GraphiQL', '<form method="post" action="/lab/graphql"><textarea name="query"></textarea></form>')
)
