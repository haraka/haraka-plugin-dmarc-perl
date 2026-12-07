import assert from 'node:assert/strict'
import http from 'node:http'
import path from 'node:path'
import { after, before, beforeEach, describe, it } from 'node:test'

import {
  callDataPost,
  getResult,
  makeConnection,
  makePlugin,
} from '@haraka/test-fixtures'

let plugin

beforeEach(() => {
  plugin = makePlugin('dmarc-perl')
})

function makeMessage({
  from = ['Mock Sender <sender@example.com>'],
  mailFrom = 'sender@example.com',
} = {}) {
  const conn = makeConnection({
    ip: '1.2.3.4',
    silent: true,
    mailFrom,
    rcptTo: ['recipient@example.com'],
  })
  for (const f of from) conn.transaction.header.add_end('From', f)
  return conn
}

function addRspamdSymbols(conn, symbols) {
  conn.transaction.results.add({ name: 'rspamd' }, { symbols })
}

async function assemble(conn) {
  return JSON.parse(await plugin.assemble_HTTP_POST(conn))
}

describe('load_dmarc_perl_ini', () => {
  it('loads host and port from config/dmarc-perl.ini', () => {
    assert.equal(plugin.cfg.main.host, '127.0.0.1')
    assert.equal(plugin.cfg.main.port, 8080)
    assert.equal(plugin.cfg.main.timeout, 10)
  })

  it('falls back to the defaults for blank settings', () => {
    const blank = makePlugin('dmarc-perl', {
      configDir: path.join(import.meta.dirname, 'blank'),
    })
    assert.equal(blank.cfg.main.host, '127.0.0.1')
    assert.equal(blank.cfg.main.port, 8080)
    assert.equal(blank.cfg.main.timeout, 10)
  })

  it('replaces an invalid timeout with the default', () => {
    const invalid = makePlugin('dmarc-perl', {
      configDir: path.join(import.meta.dirname, 'invalid-timeout'),
    })
    assert.equal(invalid.cfg.main.timeout, 10)
  })
})

describe('assemble_HTTP_POST', () => {
  it('assembles a Mail::DMARC request from the transaction', async () => {
    assert.deepEqual(await assemble(makeMessage()), {
      source_ip: '1.2.3.4',
      envelope_to: 'example.com',
      envelope_from: 'example.com',
      header_from_raw: 'Mock Sender <sender@example.com>',
      dkim: [],
      spf: [],
    })
  })
})

describe('envelope domains', () => {
  it('omits envelope_from for a null sender', async () => {
    const body = await assemble(makeMessage({ mailFrom: '<>' }))
    assert.equal('envelope_from' in body, false)
    assert.equal(body.envelope_to, 'example.com')
  })

  it('omits an address literal', async () => {
    const conn = makeMessage({ mailFrom: 'sender@[192.0.2.1]' })
    const body = await assemble(conn)
    assert.equal('envelope_from' in body, false)
  })
})

describe('header_from_raw', () => {
  it('sends the raw From, so an encoded display name cannot supply the author', async () => {
    const raw = '=?utf-8?q?=3Cx=40attacker.example=3E?= <ceo@victim.example>'
    const body = await assemble(makeMessage({ from: [raw] }))
    assert.equal(body.header_from_raw, raw)
  })

  it('sends every From header, so each author domain is evaluated', async () => {
    const conn = makeMessage({
      from: ['ceo@victim.example', 'x@attacker.example'],
    })
    const body = await assemble(conn)
    assert.equal(body.header_from_raw, 'ceo@victim.example, x@attacker.example')
  })
})

describe('dkim plugin DKIM', () => {
  it('reports each complete signature result', async () => {
    const conn = makeMessage()
    conn.transaction.notes.dkim_results = [
      { domain: 'example.com', selector: 's1', result: 'pass', identity: 'x' },
      { domain: 'example.com', result: 'fail' },
    ]
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [
      { domain: 'example.com', selector: 's1', result: 'pass' },
    ])
  })
})

describe('dkim plugin DKIM results', () => {
  it('maps invalid and tempfail to RFC 8601 results, and drops unknown ones', async () => {
    const conn = makeMessage()
    conn.transaction.notes.dkim_results = [
      { domain: 'a.example', selector: 's', result: 'invalid' },
      { domain: 'b.example', selector: 's', result: 'tempfail' },
      { domain: 'c.example', selector: 's', result: 'bogus' },
      { domain: 'd.example', selector: 's', result: 'constructor' },
    ]
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [
      { domain: 'a.example', selector: 's', result: 'permerror' },
      { domain: 'b.example', selector: 's', result: 'temperror' },
    ])
  })
})

describe('rspamd DKIM', () => {
  it('reports an unaligned signature under its own d= domain (GHSA-wg6p-2c58-495w)', async () => {
    const conn = makeMessage({ from: ['ceo@victim.example'] })
    addRspamdSymbols(conn, {
      R_DKIM_ALLOW: {
        name: 'R_DKIM_ALLOW',
        score: -0.2,
        options: ['attacker.example:s=rsa2048'],
      },
    })
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [
      { domain: 'attacker.example', selector: 'rsa2048', result: 'pass' },
    ])
  })

  it('reports each signature, passing and failing', async () => {
    const conn = makeMessage({ from: ['ceo@victim.example'] })
    addRspamdSymbols(conn, {
      R_DKIM_ALLOW: {
        name: 'R_DKIM_ALLOW',
        options: ['victim.example:s=s1', 'esp.example:s=s2'],
      },
      R_DKIM_REJECT: {
        name: 'R_DKIM_REJECT',
        options: ['victim.example:s=old'],
      },
    })
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [
      { domain: 'victim.example', selector: 's1', result: 'pass' },
      { domain: 'esp.example', selector: 's2', result: 'pass' },
      { domain: 'victim.example', selector: 'old', result: 'fail' },
    ])
  })

  it('reports nothing when the symbol has no signature options', async () => {
    const conn = makeMessage({ from: ['ceo@victim.example'] })
    addRspamdSymbols(conn, { R_DKIM_ALLOW: -0.2 })
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [])
  })

  it('defers to the dkim plugin', async () => {
    const conn = makeMessage({ from: ['ceo@victim.example'] })
    conn.transaction.notes.dkim_results = [
      { domain: 'attacker.example', selector: 'rsa2048', result: 'pass' },
    ]
    addRspamdSymbols(conn, {
      R_DKIM_ALLOW: {
        name: 'R_DKIM_ALLOW',
        options: ['victim.example:s=forged'],
      },
    })
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [
      { domain: 'attacker.example', selector: 'rsa2048', result: 'pass' },
    ])
  })
})

describe('SpamAssassin DKIM', () => {
  const VALID_AU = 'DKIM_SIGNED,DKIM_VALID,DKIM_VALID_AU'

  function withTests(conn, tests) {
    conn.transaction.notes.spamassassin = { tests }
    return conn
  }

  it('reports DKIM_VALID_AU as a pass for the sole author domain', async () => {
    const conn = withTests(
      makeMessage({ from: ['"CEO" <ceo@Victim.Example>'] }),
      VALID_AU,
    )
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [
      { domain: 'victim.example', selector: 'spamassassin', result: 'pass' },
    ])
  })

  it('ignores DKIM_VALID_AU when the From has several authors', async () => {
    const conn = withTests(
      makeMessage({ from: ['ceo@victim.example, x@attacker.example'] }),
      VALID_AU,
    )
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [])
  })

  it('ignores DKIM_VALID_AU when there are several From headers', async () => {
    const conn = withTests(
      makeMessage({ from: ['ceo@victim.example', 'x@attacker.example'] }),
      VALID_AU,
    )
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [])
  })

  it('ignores DKIM_VALID_AU when the From does not parse', async () => {
    const conn = withTests(
      makeMessage({ from: ['Mock Sender <sender@example.com'] }),
      VALID_AU,
    )
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [])
  })

  it('matches whole test names only', async () => {
    const conn = withTests(
      makeMessage({ from: ['ceo@victim.example'] }),
      'DKIM_SIGNED,LOCAL_DKIM_VALID_AU_X',
    )
    const body = await assemble(conn)
    assert.deepEqual(body.dkim, [])
  })
})

describe('SPF', () => {
  it('reports the spf plugin mfrom and helo results', async () => {
    const conn = makeMessage()
    conn.transaction.results.add(
      { name: 'spf' },
      { scope: 'mfrom', result: 'Pass', domain: 'example.com' },
    )
    conn.results.add(
      { name: 'spf' },
      { scope: 'helo', result: 'None', domain: 'mx.example.com' },
    )
    addRspamdSymbols(conn, { R_SPF_FAIL: { name: 'R_SPF_FAIL' } })
    const body = await assemble(conn)
    assert.deepEqual(body.spf, [
      { scope: 'mfrom', result: 'Pass', domain: 'example.com' },
      { scope: 'helo', result: 'None', domain: 'mx.example.com' },
    ])
  })

  it('skips an spf plugin skip, and falls back to rspamd', async () => {
    const conn = makeMessage()
    conn.transaction.results.add({ name: 'spf' }, { skip: 'host(private_ip)' })
    conn.results.add({ name: 'spf' }, { skip: 'helo(ip_literal)' })
    addRspamdSymbols(conn, { R_SPF_ALLOW: { name: 'R_SPF_ALLOW' } })
    const body = await assemble(conn)
    assert.deepEqual(body.spf, [
      { scope: 'mfrom', result: 'Pass', domain: 'example.com' },
    ])
  })

  it('labels an rspamd SPF pass with the envelope sender domain and mfrom scope', async () => {
    const conn = makeMessage()
    addRspamdSymbols(conn, { R_SPF_ALLOW: { name: 'R_SPF_ALLOW' } })
    const body = await assemble(conn)
    assert.deepEqual(body.spf, [
      { scope: 'mfrom', result: 'Pass', domain: 'example.com' },
    ])
  })

  it('ignores an rspamd SPF result for a null sender, which rspamd checked against HELO', async () => {
    const conn = makeMessage({ mailFrom: '<>' })
    addRspamdSymbols(conn, { R_SPF_ALLOW: { name: 'R_SPF_ALLOW' } })
    const body = await assemble(conn)
    assert.deepEqual(body.spf, [])
  })

  it('reports a SpamAssassin SPF result', async () => {
    const conn = makeMessage()
    conn.transaction.notes.spamassassin = { tests: 'SPF_FAIL,BAYES_00' }
    const body = await assemble(conn)
    assert.deepEqual(body.spf, [
      { scope: 'mfrom', result: 'Fail', domain: 'example.com' },
    ])
  })

  it('matches whole SpamAssassin test names only', async () => {
    const conn = makeMessage()
    conn.transaction.notes.spamassassin = {
      tests: 'T_SPF_PASS_X,SPF_HELO_PASS',
    }
    const body = await assemble(conn)
    assert.deepEqual(body.spf, [])
  })
})

describe('getJSON', () => {
  let server
  let reply
  let connections = 0

  before(async () => {
    server = http.createServer((req, res) => {
      let body = ''
      req.on('data', (chunk) => (body += chunk))
      req.on('end', () => {
        req.body = body
        reply(req, res)
      })
    })
    server.on('connection', () => connections++)
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  })

  after(() => {
    server.closeAllConnections()
    server.close()
  })

  beforeEach(() => {
    plugin.cfg.main.port = server.address().port
  })

  it('POSTs the request to /dmarc/json/validate and parses the reply', async () => {
    let received
    reply = (req, res) => {
      received = { method: req.method, url: req.url, body: req.body }
      res.end('{"result":"pass"}')
    }
    assert.deepEqual(await plugin.getJSON('{"a":1}'), { result: 'pass' })
    assert.deepEqual(received, {
      method: 'POST',
      url: '/dmarc/json/validate',
      body: '{"a":1}',
    })
  })

  it('opens a new connection for each request', async () => {
    reply = (req, res) => res.end('{"result":"pass"}')
    const before = connections
    await plugin.getJSON('{}')
    await plugin.getJSON('{}')
    assert.equal(connections - before, 2)
  })

  it('rejects a non-200 reply', async () => {
    reply = (req, res) => {
      res.statusCode = 500
      res.end()
    }
    await assert.rejects(plugin.getJSON('{}'), /Not 200 result code: 500/)
  })

  it('rejects a redirect', async () => {
    reply = (req, res) => {
      res.writeHead(303, { Location: '/elsewhere' })
      res.end('{"result":"pass"}')
    }
    await assert.rejects(plugin.getJSON('{}'), /Not 200 result code: 303/)
  })

  it('rejects a reset during the reply body', async () => {
    reply = (req, res) => {
      res.writeHead(200, { 'Content-Length': 100 })
      res.write('{"result":')
      setTimeout(() => req.socket.resetAndDestroy(), 10)
    }
    await assert.rejects(plugin.getJSON('{}'))
  })

  it('rejects a reset after a non-200 status', async () => {
    reply = (req, res) => {
      res.writeHead(500, { 'Content-Length': 100 })
      res.write('oops')
      setTimeout(() => req.socket.resetAndDestroy(), 10)
    }
    await assert.rejects(plugin.getJSON('{}'), /Not 200 result code: 500/)
    await new Promise((resolve) => setTimeout(resolve, 50))
  })

  it('times out a stalled reply', async () => {
    reply = () => {}
    plugin.cfg.main.timeout = 0.05
    await assert.rejects(plugin.getJSON('{}'), /timeout after 0.05s/)
  })

  it('rejects the error dmarc_httpd answers with a 200', async () => {
    reply = (req, res) => res.end('{"err":"invalid envelope_from at x"}')
    await assert.rejects(
      plugin.getJSON('{}'),
      /^Error: dmarc_httpd: invalid envelope_from at x$/,
    )
  })

  it('rejects a reply without a result', async () => {
    reply = (req, res) => res.end('{}')
    await assert.rejects(plugin.getJSON('{}'), /no result in the reply: \{\}/)
  })

  it('rejects an unparseable reply', async () => {
    reply = (req, res) => res.end('not json')
    await assert.rejects(plugin.getJSON('{}'), /error parsing JSON/)
  })

  it('connects to an IPv6 host', async () => {
    const server6 = http.createServer((req, res) =>
      res.end('{"result":"pass"}'),
    )
    await new Promise((resolve) => server6.listen(0, '::1', resolve))
    plugin.cfg.main.host = '::1'
    plugin.cfg.main.port = server6.address().port
    try {
      assert.deepEqual(await plugin.getJSON('{}'), { result: 'pass' })
    } finally {
      server6.close()
    }
  })

  it('reports the network error', async () => {
    plugin.cfg.main.port = await new Promise((resolve) => {
      const closed = http.createServer().listen(0, '127.0.0.1', () => {
        const { port } = closed.address()
        closed.close(() => resolve(port))
      })
    })
    await assert.rejects(plugin.getJSON('{}'), /ECONNREFUSED/)
  })
})

describe('check_dmarc', () => {
  const published = { p: 'reject', domain: 'example.com' }

  function validateAs(dmarc) {
    plugin.getJSON = async () => dmarc
  }

  function captureAuthResults(conn) {
    const entries = []
    conn.auth_results = (entry) => entries.push(entry)
    return entries
  }

  it('records a pass', async () => {
    validateAs({ result: 'pass', disposition: 'none', dkim: 'pass', published })
    const conn = makeMessage()
    const auth = captureAuthResults(conn)

    await callDataPost(plugin, conn)

    const r = getResult(conn.transaction, plugin)
    assert.equal(r.dmarc, 'pass')
    assert.equal(r.dkim, 'pass')
    assert.deepEqual(r.pass, ['(p=reject d=example.com)'])
    assert.deepEqual(auth, [
      'dmarc=pass header.from=example.com (p=reject d=example.com)',
    ])
  })

  it('records a fail and its reasons', async () => {
    validateAs({
      result: 'fail',
      disposition: 'reject',
      spf: 'fail',
      published,
      reason: [{ type: 'local_policy', comment: 'test' }],
    })
    const conn = makeMessage()
    const auth = captureAuthResults(conn)

    await callDataPost(plugin, conn)

    const r = getResult(conn.transaction, plugin)
    assert.equal(r.disposition, 'reject')
    assert.equal(r.spf, 'fail')
    assert.deepEqual(r.fail, ['(p=reject d=example.com)'])
    assert.deepEqual(r.msg, ['local_policy:test'])
    assert.deepEqual(auth, [
      'dmarc=fail header.from=example.com (p=reject d=example.com)',
    ])
  })

  it('a pass without a published policy has no comment', async () => {
    validateAs({ result: 'pass', disposition: 'none' })
    const conn = makeMessage()
    const auth = captureAuthResults(conn)
    await callDataPost(plugin, conn)
    assert.deepEqual(auth, ['dmarc=pass header.from=example.com'])
  })

  it('omits header.from when the message has more than one author', async () => {
    validateAs({ result: 'pass', disposition: 'none', published })
    const conn = makeMessage({ from: ['a@example.com, b@example.net'] })
    const auth = captureAuthResults(conn)
    await callDataPost(plugin, conn)
    assert.deepEqual(auth, ['dmarc=pass (p=reject d=example.com)'])
  })

  it('omits header.from for an address literal author', async () => {
    validateAs({ result: 'pass', disposition: 'none', published })
    const conn = makeMessage({ from: ['a@[192.0.2.1]'] })
    const auth = captureAuthResults(conn)
    await callDataPost(plugin, conn)
    assert.deepEqual(auth, ['dmarc=pass (p=reject d=example.com)'])
  })

  it('a pass with neither a policy nor a sole author is bare', async () => {
    validateAs({ result: 'pass', disposition: 'none' })
    const conn = makeMessage({ from: ['a@example.com, b@example.net'] })
    const auth = captureAuthResults(conn)
    await callDataPost(plugin, conn)
    assert.deepEqual(auth, ['dmarc=pass'])
  })

  it('omits Authentication-Results without a published policy', async () => {
    validateAs({ result: 'fail', disposition: 'none' })
    const conn = makeMessage()
    const auth = captureAuthResults(conn)

    await callDataPost(plugin, conn)

    assert.deepEqual(auth, [])
    assert.deepEqual(getResult(conn.transaction, plugin).fail, [])
  })

  it('records an error and continues', async () => {
    plugin.getJSON = async () => {
      throw new Error('ECONNREFUSED')
    }
    const conn = makeMessage()

    const { rc } = await callDataPost(plugin, conn)

    assert.equal(rc, undefined)
    assert.deepEqual(getResult(conn.transaction, plugin).err, ['ECONNREFUSED'])
  })

  it('drops a reply that arrives after the transaction ended', async () => {
    const conn = makeMessage()
    const auth = captureAuthResults(conn)
    plugin.getJSON = async () => {
      conn.reset_transaction()
      conn.init_transaction()
      return { result: 'pass', disposition: 'none', published }
    }

    const { rc } = await callDataPost(plugin, conn)

    assert.equal(rc, undefined)
    assert.equal(getResult(conn.transaction, plugin).dmarc, undefined)
    assert.deepEqual(auth, [])
  })

  it('continues without a transaction', async () => {
    const { rc } = await callDataPost(plugin, makeConnection())
    assert.equal(rc, undefined)
  })
})
