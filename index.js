'use strict'

const http = require('node:http')
const { text } = require('node:stream/consumers')

const { parseFrom } = require('@haraka/email-address')

const rspamd_dkim_results = { R_DKIM_ALLOW: 'pass', R_DKIM_REJECT: 'fail' }

exports.register = function () {
  this.load_dmarc_perl_ini()
  this.register_hook('data_post', 'check_dmarc')
}

exports.load_dmarc_perl_ini = function () {
  this.cfg = this.config.get(
    'dmarc-perl.ini',
    { booleans: ['-main.reject'] },
    () => this.load_dmarc_perl_ini(),
  )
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
    if (!domain || !selector || !result) continue
    body.dkim.push({ domain, selector, result })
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
  return authors[0].host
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
  const mfrom = connection.transaction.results.get('spf')
  if (mfrom) {
    body.spf.push({
      scope: 'mfrom',
      result: mfrom.result,
      domain: mfrom.domain,
    })
  }

  const helo = connection.results.get('spf')
  if (helo) {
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

exports.assemble_HTTP_POST = async function (connection) {
  const txn = connection.transaction
  const body = {
    source_ip: connection.remote.ip,
    envelope_to: txn.rcpt_to[0].host,
    envelope_from: txn.mail_from.host,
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
  try {
    return JSON.parse(body)
  } catch (err) {
    throw new Error(`error parsing JSON: ${err}`, { cause: err })
  }
}

// node:http, because fetch refuses the Fetch spec's "bad ports" and follows
// redirects, which turns a 302/303 POST into a GET without the message data
exports.getJSON = function (postData) {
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

exports.record_verdict = function (connection, txn, dmarc) {
  txn.results.add(this, { dmarc: dmarc.result, disposition: dmarc.disposition })
  if (dmarc.dkim) txn.results.add(this, { dkim: dmarc.dkim })
  if (dmarc.spf) txn.results.add(this, { spf: dmarc.spf })

  const auth_pub = dmarc.published
    ? `(p=${dmarc.published.p} d=${dmarc.published.domain})`
    : ''

  if (dmarc.result === 'pass') {
    txn.results.add(this, { pass: auth_pub, emit: true })
    connection.auth_results(`dmarc=pass ${auth_pub}`)
    return
  }

  // without a published policy there is no DMARC verdict to report
  if (dmarc.published) {
    txn.results.add(this, { fail: auth_pub, emit: true })
    connection.auth_results(`dmarc=fail ${auth_pub}`)
  }
  for (const { type, comment } of dmarc.reason ?? []) {
    txn.results.add(this, { msg: `${type}:${comment}`, emit: true })
  }
}

exports.check_dmarc = async function (next, connection) {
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
