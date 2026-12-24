// Values that have the form of a credential or of personal data and belong to nobody. They are
// computed, so the repository holds nothing a secret scanner could mistake for a leak.
'use strict'

const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
const HEX = '0123456789abcdef'

let state = 20_261_224
const next = () => (state = (state * 48_271) % 2_147_483_647)

const token = (length, alphabet = LETTERS) =>
  Array.from({ length }, () => alphabet[next() % alphabet.length]).join('')
const hex = (length) => token(length, HEX)
const digits = (length) => token(length, '123456789')

/** `prefix` with the last digit that makes it pass the Luhn check. */
function luhn(prefix) {
  const sum = [...prefix].reverse().reduce((total, digit, i) => {
    const d = Number(digit) * (i % 2 === 0 ? 2 : 1)
    return total + (d > 9 ? d - 9 : d)
  }, 0)
  return prefix + ((10 - (sum % 10)) % 10)
}

/** A German account number with valid check digits. */
function iban() {
  const account = digits(18)
  const check = 98n - (BigInt(`${account}131400`) % 97n)
  return `DE${String(check).padStart(2, '0')}${account}`
}

/** One line per secret detector: `[detector, value]`. */
const secrets = [
  ['SEC-AWS-ACCESS-KEY', `AKIA${token(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`],
  ['SEC-GITHUB-PAT', `ghp_${token(36)}`],
  ['SEC-GITLAB-PAT', `glpat-${token(20)}`],
  ['SEC-STRIPE-LIVE', `sk_live_${token(24)}`],
  ['SEC-OPENAI-KEY', `sk-proj-${token(48)}`],
  ['SEC-ANTHROPIC-KEY', `sk-ant-api03-${token(48)}`],
  ['SEC-GOOGLE-API-KEY', `AIza${token(35)}`],
  ['SEC-SLACK-TOKEN', `xoxb-${digits(12)}-${token(24)}`],
  ['SEC-DISCORD-WEBHOOK', `https://discord.com/api/webhooks/${digits(18)}/${token(60)}`],
  ['SEC-SENDGRID-KEY', `SG.${token(22)}.${token(43)}`],
  ['SEC-HF-TOKEN', `hf_${token(34)}`],
  ['SEC-NPM-TOKEN', `npm_${token(36)}`],
  ['SEC-PYPI-TOKEN', `pypi-AgEIcHlwaS5vcmc${token(60)}`],
  ['SEC-PRIVATE-KEY', `-----BEGIN ${'RSA '}PRIVATE KEY-----`],
  ['SEC-DATABASE-URI', `postgres://shop:${token(20)}@db.shop.invalid:5432/shop`],
  ['SEC-GENERIC-ASSIGN', `client_secret = "${token(40)}"`],
  ['SEC-DIGITALOCEAN-TOKEN', `dop_v1_${hex(64)}`],
  ['SEC-SUPABASE-TOKEN', `sbp_${hex(40)}`],
  ['SEC-HASHICORP-VAULT-TOKEN', `hvs.${token(32)}`],
  ['SEC-INFISICAL-TOKEN', `st.${hex(24)}.${hex(24)}.${hex(24)}`],
  ['SEC-GRAFANA-TOKEN', `glsa_${token(40)}`],
  ['SEC-LINEAR-API-KEY', `lin_api_${token(40)}`],
  ['SEC-DOCKER-HUB-PAT', `dckr_pat_${token(27)}`],
  ['SEC-CRATES-IO-TOKEN', `cio${token(32)}`],
  ['SEC-RUBYGEMS-KEY', `rubygems_${hex(48)}`],
  ['SEC-GROQ-API-KEY', `gsk_${token(52)}`],
  ['SEC-REPLICATE-TOKEN', `r8_${token(37)}`],
  ['SEC-PERPLEXITY-KEY', `pplx-${hex(48)}`],
  ['SEC-SHOPIFY-TOKEN', `shpat_${hex(32)}`],
  ['SEC-SQUARE-SECRET', `sq0csp-${token(43)}`],
  ['SEC-TWILIO-API-KEY', `SK${hex(32)}`],
  ['SEC-MAILGUN-KEY', `key-${hex(32)}`],
  ['SEC-TELEGRAM-BOT', `${digits(10)}:AA${token(33)}`],
  ['SEC-AGE-SECRET-KEY', `AGE-SECRET-KEY-1${token(58, 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L')}`],
  ['SEC-AZURE-SAS-TOKEN', `https://shop.blob.invalid/x?sv=2024-01-01&ss=b&sig=${token(43)}`],
  ['SEC-GCP-SERVICE-ACCOUNT', JSON.stringify({ type: 'service_account', project_id: 'shop', private_key_id: hex(40) })]
]

const personalData = [
  ['PII-PAYMENT-CARD', luhn(`400000${digits(9)}`)],
  ['PII-US-SSN', `${digits(3).replace(/^[69]/, '2')}-${digits(2)}-${digits(4)}`],
  ['PII-IBAN', iban()]
]

module.exports = { personalData, secrets, token }
