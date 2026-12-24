// Certificates are made at start-up: their dates are relative to today, and no key is ever stored.
'use strict'

const crypto = require('node:crypto')

const DAY = 86_400_000

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts)
  if (body.length < 0x80) return Buffer.concat([Buffer.from([tag, body.length]), body])
  // DER takes the shortest length: one byte up to 255.
  const size = Buffer.from(body.length > 0xff ? [body.length >> 8, body.length & 0xff] : [body.length])
  return Buffer.concat([Buffer.from([tag, 0x80 | size.length]), size, body])
}
const sequence = (...parts) => der(0x30, ...parts)
const oid = (hex) => der(0x06, Buffer.from(hex, 'hex'))
const NULL = der(0x05)
const COMMON_NAME = '550403'
const SUBJECT_ALT_NAME = '551d11'

const SIGNATURES = {
  sha1WithRSA: { algorithm: sequence(oid('2a864886f70d010105'), NULL), digest: 'sha1' },
  ecdsaWithSHA256: { algorithm: sequence(oid('2a8648ce3d040302')), digest: 'sha256' }
}

const distinguishedName = (cn) =>
  sequence(der(0x31, sequence(oid(COMMON_NAME), der(0x0c, Buffer.from(cn)))))

const time = (ms) =>
  der(0x18, Buffer.from(new Date(ms).toISOString().replace(/[-:T]/g, '').replace(/\.\d+/, '')))

const pem = (bytes) =>
  `-----BEGIN CERTIFICATE-----\n${bytes.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`

/** A self-signed certificate for `host`, valid from `from` to `to` days from now. */
function certificate({ keys, signature, host, from, to }) {
  const { algorithm, digest } = SIGNATURES[signature]
  const name = distinguishedName(host)
  const altNames = sequence(der(0x82, Buffer.from(host)))
  const body = sequence(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.concat([Buffer.from([1]), crypto.randomBytes(8)])),
    algorithm,
    name,
    sequence(time(Date.now() + from * DAY), time(Date.now() + to * DAY)),
    name,
    keys.publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, sequence(sequence(oid(SUBJECT_ALT_NAME), der(0x04, altNames))))
  )
  const signed = crypto.sign(digest, body, keys.privateKey)
  return pem(sequence(body, algorithm, der(0x03, Buffer.from([0]), signed)))
}

function profile(spec) {
  return {
    key: spec.keys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: certificate(spec)
  }
}

/** One listener per certificate problem the TLS assessment names. */
function tlsProfiles() {
  const elliptic = () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return [
    {
      // Expired, signed with SHA-1, for another host, and no TLS 1.3.
      port: 3443,
      options: {
        ...profile({
          keys: crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }),
          signature: 'sha1WithRSA',
          host: 'old-shop.invalid',
          from: -400,
          to: -35
        }),
        maxVersion: 'TLSv1.2',
        ciphers: 'DEFAULT@SECLEVEL=0'
      }
    },
    {
      port: 3444,
      options: profile({
        keys: elliptic(), signature: 'ecdsaWithSHA256', host: 'localhost', from: 30, to: 400
      })
    },
    {
      port: 3445,
      options: profile({
        keys: elliptic(), signature: 'ecdsaWithSHA256', host: 'localhost', from: -60, to: 10
      })
    },
    {
      // A 1024-bit RSA key.
      port: 3446,
      options: {
        ...profile({
          keys: crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }),
          signature: 'sha1WithRSA',
          host: 'localhost',
          from: -60,
          to: 400
        }),
        maxVersion: 'TLSv1.2',
        ciphers: 'DEFAULT@SECLEVEL=0'
      }
    }
  ]
}

module.exports = { tlsProfiles }
