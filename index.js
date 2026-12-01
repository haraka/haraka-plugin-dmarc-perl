'use strict';

// DMARC for Haraka  (using Mail::DMARC HTTP service)

const http       = require('http');
// const Address    = require('address-rfc2821').Address;
const addrparser = require('address-rfc2822');

let host = '127.0.0.1';
let port = '8080';

exports.register = function () {
    this.load_dmarc_perl_ini();
}

exports.load_dmarc_perl_ini = function () {

    this.cfg = this.config.get('dmarc-perl.ini', {
        booleans: [
            '-main.reject',
        ],
    },
    () => {
        this.load_dmarc_perl_ini();
    });

    if (this.cfg.main.host) { host = this.cfg.main.host; }
    if (this.cfg.main.port) { port = this.cfg.main.port; }
}

function get_dkim_plugin_results (txn, body) {
    if (!txn.notes.dkim_results) return;

    for (const d of txn.notes.dkim_results) {
        if (!d.domain || !d.selector || !d.result) continue;
        body.dkim.push({
            domain:   d.domain,
            selector: d.selector,
            result:   d.result,
        });
    }
}

function get_spamassassin_tests (txn) {
    const tests = txn.notes.spamassassin?.tests;
    if (!tests) return new Set();
    return new Set(String(tests).split(','));
}

// DKIM_VALID_AU means a signature matched *an* author domain, so it only
// identifies the signer when the message has exactly one author.
function get_sole_author_domain (txn) {
    const from_headers = txn.header.get_all('From');
    if (from_headers.length !== 1) return;

    let authors;
    try {
        authors = addrparser.parse(from_headers[0]);
    }
    catch (ignore) {
        return;
    }
    if (authors.length !== 1 || typeof authors[0].host !== 'function') return;
    return authors[0].host().toLowerCase();
}

function get_spamassassin_dkim (txn, body) {
    if (body.dkim.length) return;
    if (!get_spamassassin_tests(txn).has('DKIM_VALID_AU')) return;

    const domain = get_sole_author_domain(txn);
    if (!domain) return;

    body.dkim.push({ domain, selector: 'spamassassin', result: 'pass' });
}

const rspamd_dkim_results = { R_DKIM_ALLOW: 'pass', R_DKIM_REJECT: 'fail' };

// rspamd lists each signature as a symbol option: "<d=>:s=<selector>"
function get_rspamd_dkim (txn, body) {
    if (body.dkim.length) return;

    const symbols = txn.results.get('rspamd')?.symbols;
    if (!symbols) return;

    for (const [symbol, result] of Object.entries(rspamd_dkim_results)) {
        const options = symbols[symbol]?.options;
        if (!Array.isArray(options)) continue;

        for (const option of options) {
            const [domain, selector] = String(option).split(':s=');
            if (!domain || !selector) continue;
            body.dkim.push({ domain, selector, result });
        }
    }
}

function get_spf_results (connection, body) {

    const txn = connection.transaction;

    // SPF mfrom
    if (txn) {
        const mf_spf = txn.results.get('spf');
        if (mf_spf) body.spf.push({ scope: 'mfrom', result: mf_spf.result, domain: mf_spf.domain });
    }

    // SPF helo
    const h_spf = connection.results.get('spf');
    if (h_spf) body.spf.push({ scope: 'helo', result: h_spf.result, domain: h_spf.domain });
}

// rspamd and SpamAssassin check SPF for HELO when the sender is null
function get_rspamd_spf (txn, body) {
    if (body.spf.length) return;
    const domain = txn.mail_from?.host;
    if (!domain) return;

    const symbols = txn.results.get('rspamd')?.symbols;
    if (!symbols) return;

    if (symbols.R_SPF_ALLOW !== undefined) {
        body.spf.push({ scope: 'mfrom', result: 'Pass', domain });
    }
    if (symbols.R_SPF_FAIL !== undefined) {
        body.spf.push({ scope: 'mfrom', result: 'Fail', domain });
    }
}

function get_spamassassin_spf (txn, body) {
    if (body.spf.length) return;
    const domain = txn.mail_from?.host;
    if (!domain) return;

    const sa_tests = get_spamassassin_tests(txn);
    if (sa_tests.has('SPF_PASS')) {
        body.spf.push({ scope: 'mfrom', result: 'Pass', domain });
    }
    if (sa_tests.has('SPF_FAIL')) {
        body.spf.push({ scope: 'mfrom', result: 'Fail', domain });
    }
}

// Raw, not RFC 2047 decoded: decoding lets a display name inject an address
// that Mail::DMARC would take as the author. Joining every From header lets
// Mail::DMARC evaluate each author domain (RFC 9989 11.5).
function get_header_from_raw (txn) {
    return txn.header.get_all('From').map(h => h.trim()).join(', ');
}

exports.assemble_HTTP_POST = function (connection) {

    return new Promise((resolve, reject) => {
        const txn = connection.transaction;
        const body = {
            source_ip:       connection.remote.ip,
            envelope_to:     txn.rcpt_to[0].host,
            envelope_from:   txn.mail_from.host,
            header_from_raw: get_header_from_raw(txn),
            dkim:            [],
            spf : [
                /* { domain => 'example.com', scope => 'mfrom', result => 'pass' } */
            ],
        };

        // populate DKIM results from...
        get_dkim_plugin_results(txn, body);
        get_rspamd_dkim(txn, body);
        get_spamassassin_dkim(txn, body);

        // populate SPF results from...
        get_spf_results(connection, body);  // SPF plugin
        get_rspamd_spf(txn, body);          // rspamd
        get_spamassassin_spf(txn, body);    // Spamassassin

        resolve(JSON.stringify(body));
    })
}

function get_http_opts (md_string) {
    return new Promise(resolve => {
        resolve({
            host,
            port,
            method: 'POST',
            path: '/dmarc/json/validate',
            headers: {
                'Content-Type': 'application/json; charset=utf-8',
                'Content-Length': Buffer.byteLength(md_string),
            }
        })
    })
}

exports.getJSON = function (postData) {

    return new Promise((resolve, reject) => {

        get_http_opts(postData).then(httpOpts => {

            const req = http.request(httpOpts, (res) => {

                if (res.statusCode !== 200) {
                    reject(new Error(`Not 200 result code: ${res.statusCode}`));
                    return;
                }

                res.setEncoding('utf8');
                let responseStr = '';

                res.on('data', (chunk) => { responseStr += chunk; })

                res.on('end', () => {

                    try {
                        const resObj = JSON.parse(responseStr);
                        resolve(resObj);
                    }
                    catch (e) {
                        reject(new Error(`error parsing JSON: ${e}`));
                    }
                })
            })

            req.on('error', e => { reject(e) })

            req.write(postData)
            req.end();

        }).catch(reject);
    })
}

exports.hook_data_post = function (next, connection) {
    const plugin = this;

    plugin.assemble_HTTP_POST(connection)
        .then(plugin.getJSON)
        .then(dmarc => {

            if (!connection.transaction) return next();

            let auth_pub = '';
            if (dmarc.published) {
                auth_pub = `(p=${dmarc.published.p} d=${dmarc.published.domain})`;
            }

            connection.transaction.results.add(plugin, {
                dmarc:       dmarc.result,
                disposition: dmarc.disposition,
            });
            if (dmarc.dkim) {
                connection.transaction.results.add(plugin, { dkim: dmarc.dkim });
            }
            if (dmarc.spf) {
                connection.transaction.results.add(plugin, { spf: dmarc.spf });
            }

            if (dmarc.result === 'pass') {
                connection.transaction.results.add(plugin, { pass: auth_pub, emit: true });
                connection.auth_results(`dmarc=pass ${auth_pub}`);
            }
            else {
                if (dmarc.published) {      // DMARC alignment failed
                    connection.transaction.results.add(plugin, { fail: auth_pub, emit: true });
                    connection.auth_results(`dmarc=fail ${auth_pub}`);
                }
                if (dmarc.reason) {
                    for (const reason of dmarc.reason) {
                        connection.transaction.results.add(plugin, { msg: `${reason.type}:${reason.comment}`, emit: true });
                    }
                }
            }

            next();
        })
        .catch(e => {
            if (connection.transaction) {
                connection.transaction.results.add(plugin, {err: e.message});
            }
            connection.logerror(plugin, `error: ${e.message}`);
            next();
        })
}
