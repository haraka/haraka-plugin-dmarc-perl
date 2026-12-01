
// node.js built-in modules
const assert   = require('assert');

// npm modules
const fixtures    = require('haraka-test-fixtures');
const ResultStore = require('haraka-results')

const Address     = require('address-rfc2821').Address;

beforeEach(function (done) {
    this.plugin = new fixtures.plugin('dmarc-perl');
    // console.log(this.plugin.config);
    done();  // if a test hangs, assure you called done()
})

describe('dmarc-perl', () => {
    it('loads', function (done) {
        assert.ok(this.plugin);
        done();
    })
})

describe('load_dmarc_perl_ini', () => {
    it('loads dmarc-perl.ini from config/dmarc-perl.ini', function (done) {
        this.plugin.load_dmarc_perl_ini();
        assert.ok(this.plugin.cfg);
        done();
    })

    it('initializes port', function (done) {
        this.plugin.load_dmarc_perl_ini();
        assert.equal(this.plugin.cfg.main.port, '8080', this.plugin.cfg);
        done();
    })
})

function getConnection () {
    const conn = fixtures.connection.createConnection();
    conn.transaction = fixtures.transaction.createTransaction();
    conn.remote = { ip: '1.2.3.4' }
    conn.transaction.rcpt_to.push(new Address('recipient@example.com'));
    conn.transaction.mail_from = new Address('sender@example.com');
    conn.transaction.header.add('From', 'Mock Sender <sender@example.com')
    conn.transaction.results = new ResultStore(conn.transaction);
    conn.transaction.notes.dkim_results = [];
    return conn;
}

describe('assemble_HTTP_POST', () => {
    const expected = {"source_ip":"1.2.3.4","envelope_to":"example.com","envelope_from":"example.com","header_from_raw":"Mock Sender <sender@example.com","dkim":[],"spf":[]};

    before(function (done) {
        this.connection = getConnection()
        done();
    })

    it('assembles Mail::DMARC request from Haraka connection', function (done) {
        this.plugin.assemble_HTTP_POST(this.connection).then((req) => {
            assert.deepEqual(JSON.parse(req), expected);
            // console.log(r);
            done();
        }).catch(done);
    })
})

// const plugin = this doesn't work inside a promise running as plugin
// for now, not exported
describe.skip('get_http_opts', function () {

    const expected = {
        host: '127.0.0.1',
        port: '8080',
        method: 'POST',
        path: '/dmarc/json/validate',
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': 152
        }
    }

    before(function (done) {
        this.connection = getConnection()
        done();
    })

    it('returns a HTTP request object', function (done) {
        this.plugin.assemble_HTTP_POST(this.connection).then(this.plugin.get_http_opts).then((r) => {
            assert.deepEqual(r, expected);
            done();
        }).catch(done)
    })
})

function getMessageConnection (from_headers) {
    const conn = getConnection();
    const txn = conn.transaction;
    txn.header.remove('From');
    for (const from of from_headers) txn.header.add_end('From', from);
    txn.notes.dkim_results = undefined;
    return conn;
}

function addRspamdSymbols (txn, symbols) {
    txn.results.add({ name: 'rspamd' }, { symbols });
}

async function assemble (plugin, conn) {
    return JSON.parse(await plugin.assemble_HTTP_POST(conn));
}

describe('header_from_raw', () => {
    it('sends the raw From, so an encoded display name cannot supply the author', async function () {
        const raw = '=?utf-8?q?=3Cx=40attacker.example=3E?= <ceo@victim.example>';
        const body = await assemble(this.plugin, getMessageConnection([raw]));
        assert.equal(body.header_from_raw, raw);
    })

    it('sends every From header, so each author domain is evaluated', async function () {
        const conn = getMessageConnection(['ceo@victim.example', 'x@attacker.example']);
        const body = await assemble(this.plugin, conn);
        assert.equal(body.header_from_raw, 'ceo@victim.example, x@attacker.example');
    })
})

describe('rspamd DKIM', () => {
    it('reports an unaligned signature under its own d= domain (GHSA-wg6p-2c58-495w)', async function () {
        const conn = getMessageConnection(['ceo@victim.example']);
        addRspamdSymbols(conn.transaction, {
            R_DKIM_ALLOW: { name: 'R_DKIM_ALLOW', score: -0.2, options: ['attacker.example:s=rsa2048'] },
        });
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, [
            { domain: 'attacker.example', selector: 'rsa2048', result: 'pass' },
        ]);
    })

    it('reports each signature, passing and failing', async function () {
        const conn = getMessageConnection(['ceo@victim.example']);
        addRspamdSymbols(conn.transaction, {
            R_DKIM_ALLOW:  { name: 'R_DKIM_ALLOW', options: ['victim.example:s=s1', 'esp.example:s=s2'] },
            R_DKIM_REJECT: { name: 'R_DKIM_REJECT', options: ['victim.example:s=old'] },
        });
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, [
            { domain: 'victim.example', selector: 's1', result: 'pass' },
            { domain: 'esp.example', selector: 's2', result: 'pass' },
            { domain: 'victim.example', selector: 'old', result: 'fail' },
        ]);
    })

    it('reports nothing when the symbol has no signature options', async function () {
        const conn = getMessageConnection(['ceo@victim.example']);
        addRspamdSymbols(conn.transaction, { R_DKIM_ALLOW: -0.2 });
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, []);
    })

    it('defers to the dkim plugin', async function () {
        const conn = getMessageConnection(['ceo@victim.example']);
        conn.transaction.notes.dkim_results = [
            { domain: 'attacker.example', selector: 'rsa2048', result: 'pass' },
        ];
        addRspamdSymbols(conn.transaction, {
            R_DKIM_ALLOW: { name: 'R_DKIM_ALLOW', options: ['victim.example:s=forged'] },
        });
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, [
            { domain: 'attacker.example', selector: 'rsa2048', result: 'pass' },
        ]);
    })
})

describe('SpamAssassin DKIM', () => {
    function withTests (conn, tests) {
        conn.transaction.notes.spamassassin = { tests };
        return conn;
    }

    it('reports DKIM_VALID_AU as a pass for the sole author domain', async function () {
        const conn = withTests(getMessageConnection(['"CEO" <ceo@Victim.Example>']), 'DKIM_SIGNED,DKIM_VALID,DKIM_VALID_AU');
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, [
            { domain: 'victim.example', selector: 'spamassassin', result: 'pass' },
        ]);
    })

    it('ignores DKIM_VALID_AU when the From has several authors', async function () {
        const conn = withTests(getMessageConnection(['ceo@victim.example, x@attacker.example']), 'DKIM_SIGNED,DKIM_VALID,DKIM_VALID_AU');
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, []);
    })

    it('ignores DKIM_VALID_AU when there are several From headers', async function () {
        const conn = withTests(getMessageConnection(['ceo@victim.example', 'x@attacker.example']), 'DKIM_SIGNED,DKIM_VALID,DKIM_VALID_AU');
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, []);
    })

    it('matches whole test names only', async function () {
        const conn = withTests(getMessageConnection(['ceo@victim.example']), 'DKIM_SIGNED,LOCAL_DKIM_VALID_AU_X');
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.dkim, []);
    })
})

describe('rspamd and SpamAssassin SPF', () => {
    it('labels an rspamd SPF pass with the envelope sender domain and mfrom scope', async function () {
        const conn = getMessageConnection(['ceo@example.com']);
        addRspamdSymbols(conn.transaction, { R_SPF_ALLOW: { name: 'R_SPF_ALLOW' } });
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.spf, [{ scope: 'mfrom', result: 'Pass', domain: 'example.com' }]);
    })

    it('ignores an rspamd SPF result for a null sender, which rspamd checked against HELO', async function () {
        const conn = getMessageConnection(['ceo@example.com']);
        conn.transaction.mail_from = new Address('<>');
        addRspamdSymbols(conn.transaction, { R_SPF_ALLOW: { name: 'R_SPF_ALLOW' } });
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.spf, []);
    })

    it('matches whole SpamAssassin test names only', async function () {
        const conn = getMessageConnection(['ceo@example.com']);
        conn.transaction.notes.spamassassin = { tests: 'T_SPF_PASS_X,SPF_HELO_PASS' };
        const body = await assemble(this.plugin, conn);
        assert.deepEqual(body.spf, []);
    })
})
