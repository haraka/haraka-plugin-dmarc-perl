import http from 'node:http'
import { text } from 'node:stream/consumers'

import { parseFrom } from '@haraka/email-address'

/**
 * @typedef {object} DmarcReply the JSON dmarc_httpd answers with
 * @property {string} [result] pass or fail
 * @property {string} [err] why dmarc_httpd couldn't validate the message
 * @property {string} [disposition]
 * @property {string} [dkim]
 * @property {string} [spf]
 * @property {{ p: string, domain: string }} [published]
 * @property {Array<{ type: string, comment: string }>} [reason]
 */

const rspamd_dkim_results = { R_DKIM_ALLOW: 'pass', R_DKIM_REJECT: 'fail' }

// Mail::DMARC takes the RFC 8601 results; the dkim plugin also gives invalid and tempfail
/** @type {Record<string, string>} */
const dkim_results = {
  pass: 'pass',
  fail: 'fail',
  neutral: 'neutral',
  none: 'none',
  policy: 'policy',
  permerror: 'permerror',
  temperror: 'temperror',
  invalid: 'permerror',
  tempfail: 'temperror',
}

export function register() {
  this.load_dmarc_perl_ini()
  this.register_hook('data_post', 'check_dmarc')
}

export function load_dmarc_perl_ini() {
  this.cfg = this.config.get('dmarc-perl.ini', () => this.load_dmarc_perl_ini())
  this.cfg.main.host ||= '127.0.0.1'
  this.cfg.main.port ||= 8080

  const { timeout } = this.cfg.main
  if (!(Number.isFinite(timeout) && timeout > 0)) {
    if (timeout !== undefined && timeout !== '') {
      this.logwarn(`invalid [main] timeout=${timeout}, using 10`)
    }
    this.cfg.main.timeout = 10
  }
}

function get_dkim_plugin_results(txn, body) {
  for (const { domain, selector, result } of txn.notes.dkim_results ?? []) {
    if (!domain || !selector || !Object.hasOwn(dkim_results, result)) continue
    body.dkim.push({ domain, selector, result: dkim_results[result] })
  }
}

function get_spamassassin_tests(txn) {
  const tests = txn.notes.spamassassin?.tests
  if (!tests) return new Set()
  return new Set(String(tests).split(','))
}

// DKIM_VALID_AU means a signature matched *an* author domain, so it only
// identifies the signer when the message has exactly one author.
function get_sole_author_domain(txn) {
  const from_headers = txn.header.get_all('From')
  if (from_headers.length !== 1) return

  let authors
  try {
    authors = parseFrom(from_headers[0].trim())
  } catch {
    return
  }
  if (authors.length !== 1) return
  // a DNS name only: it goes into Authentication-Results and to Mail::DMARC
  const { host } = authors[0]
  return /^[a-z0-9.-]+$/i.test(host) ? host : undefined
}

function get_spamassassin_dkim(txn, body) {
  if (body.dkim.length) return
  if (!get_spamassassin_tests(txn).has('DKIM_VALID_AU')) return

  const domain = get_sole_author_domain(txn)
  if (!domain) return

  body.dkim.push({ domain, selector: 'spamassassin', result: 'pass' })
}

// rspamd lists each signature as a symbol option: "<d=>:s=<selector>"
function get_rspamd_dkim(txn, body) {
  if (body.dkim.length) return

  const symbols = txn.results.get('rspamd')?.symbols
  if (!symbols) return

  for (const [symbol, result] of Object.entries(rspamd_dkim_results)) {
    const options = symbols[symbol]?.options
    if (!Array.isArray(options)) continue

    for (const option of options) {
      const [domain, selector] = String(option).split(':s=')
      if (!domain || !selector) continue
      body.dkim.push({ domain, selector, result })
    }
  }
}

function get_spf_results(connection, body) {
  // the spf plugin also records a skip, with no result
  const mfrom = connection.transaction.results.get('spf')
  if (mfrom?.result) {
    body.spf.push({
      scope: 'mfrom',
      result: mfrom.result,
      domain: mfrom.domain,
    })
  }

  const helo = connection.results.get('spf')
  if (helo?.result) {
    body.spf.push({ scope: 'helo', result: helo.result, domain: helo.domain })
  }
}

// rspamd and SpamAssassin check SPF for HELO when the sender is null
function get_rspamd_spf(txn, body) {
  if (body.spf.length) return
  const domain = txn.mail_from?.host
  if (!domain) return

  const symbols = txn.results.get('rspamd')?.symbols
  if (!symbols) return

  if (symbols.R_SPF_ALLOW !== undefined) {
    body.spf.push({ scope: 'mfrom', result: 'Pass', domain })
  }
  if (symbols.R_SPF_FAIL !== undefined) {
    body.spf.push({ scope: 'mfrom', result: 'Fail', domain })
  }
}

function get_spamassassin_spf(txn, body) {
  if (body.spf.length) return
  const domain = txn.mail_from?.host
  if (!domain) return

  const sa_tests = get_spamassassin_tests(txn)
  if (sa_tests.has('SPF_PASS')) {
    body.spf.push({ scope: 'mfrom', result: 'Pass', domain })
  }
  if (sa_tests.has('SPF_FAIL')) {
    body.spf.push({ scope: 'mfrom', result: 'Fail', domain })
  }
}

// Raw, not RFC 2047 decoded: decoding lets a display name inject an address
// that Mail::DMARC would take as the author. Joining every From header lets
// Mail::DMARC evaluate each author domain (RFC 9989 11.5).
function get_header_from_raw(txn) {
  return txn.header
    .get_all('From')
    .map((h) => h.trim())
    .join(', ')
}

// Mail::DMARC refuses a request whose envelope domain is missing or an
// address literal, as for a null sender, so leave those out
function envelope_domain(name, host) {
  if (!host || host.startsWith('[')) return {}
  return { [name]: host }
}

/**
 * @param {any} connection
 * @returns {Promise<string>} the JSON request body for dmarc_httpd
 */
export async function assemble_HTTP_POST(connection) {
  const txn = connection.transaction
  const body = {
    source_ip: connection.remote.ip,
    ...envelope_domain('envelope_to', txn.rcpt_to[0]?.host),
    ...envelope_domain('envelope_from', txn.mail_from?.host),
    header_from_raw: get_header_from_raw(txn),
    dkim: [],
    spf: [],
  }

  get_dkim_plugin_results(txn, body)
  get_rspamd_dkim(txn, body)
  get_spamassassin_dkim(txn, body)

  get_spf_results(connection, body)
  get_rspamd_spf(txn, body)
  get_spamassassin_spf(txn, body)

  return JSON.stringify(body)
}

function parse_json(body) {
  let reply
  try {
    reply = JSON.parse(body)
  } catch (err) {
    throw new Error(`error parsing JSON: ${err}`, { cause: err })
  }
  // dmarc_httpd answers 200 with { err } when it can't validate the message
  if (reply?.err) throw new Error(`dmarc_httpd: ${reply.err}`)
  if (typeof reply?.result !== 'string') {
    throw new Error(`no result in the reply: ${body}`)
  }
  return reply
}

// node:http, because fetch refuses the Fetch spec's "bad ports" and follows
// redirects, which turns a 302/303 POST into a GET without the message data
/**
 * @param {string} postData
 * @returns {Promise<DmarcReply>}
 */
export function getJSON(postData) {
  const { host, port, timeout } = this.cfg.main
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host,
        port,
        method: 'POST',
        path: '/dmarc/json/validate',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(postData),
        },
        timeout: timeout * 1000,
        // a pooled socket that dmarc_httpd closed while idle fails the next POST
        agent: false,
      },
      (res) => {
        res.on('error', reject)
        if (res.statusCode !== 200) {
          res.resume()
          reject(new Error(`Not 200 result code: ${res.statusCode}`))
          return
        }
        text(res).then(parse_json).then(resolve, reject)
      },
    )
    req.on('timeout', () => req.destroy(new Error(`timeout after ${timeout}s`)))
    req.on('error', reject)
    req.end(postData)
  })
}

/**
 * @param {any} connection
 * @param {any} txn
 * @param {DmarcReply} dmarc
 */
export function record_verdict(connection, txn, dmarc) {
  txn.results.add(this, { dmarc: dmarc.result, disposition: dmarc.disposition })
  if (dmarc.dkim) txn.results.add(this, { dkim: dmarc.dkim })
  if (dmarc.spf) txn.results.add(this, { spf: dmarc.spf })

  const auth_pub = dmarc.published
    ? `(p=${dmarc.published.p} d=${dmarc.published.domain})`
    : ''
  // RFC 7489 §11.2
  const header_from = get_sole_author_domain(txn)
  const auth_props = [header_from && `header.from=${header_from}`, auth_pub]
    .filter(Boolean)
    .join(' ')

  if (dmarc.result === 'pass') {
    txn.results.add(this, { pass: auth_pub, emit: true })
    connection.auth_results(`dmarc=pass ${auth_props}`.trim())
    return
  }

  // without a published policy there is no DMARC verdict to report
  if (dmarc.published) {
    txn.results.add(this, { fail: auth_pub, emit: true })
    connection.auth_results(`dmarc=fail ${auth_props}`.trim())
  }
  for (const { type, comment } of dmarc.reason ?? []) {
    txn.results.add(this, { msg: `${type}:${comment}`, emit: true })
  }
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 */
export async function check_dmarc(next, connection) {
  const txn = connection.transaction
  if (!txn) return next()
  try {
    const dmarc = await this.getJSON(await this.assemble_HTTP_POST(connection))
    // a reply that outlasts Haraka's plugin timeout belongs to an ended message
    if (connection.transaction === txn) {
      this.record_verdict(connection, txn, dmarc)
    } else {
      connection.logwarn(this, 'transaction ended before the DMARC reply')
    }
  } catch (err) {
    if (connection.transaction === txn) {
      txn.results.add(this, { err: err.message })
    } else {
      connection.logerror(this, err.message)
    }
  }
  next()
}
