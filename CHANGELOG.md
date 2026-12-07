# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/).

### Unreleased

### [2.0.0] - 2026-12-07

- change: ESM, requires Node 24; .d.ts from JSDoc
- change: remove the unused [main] reject
- fix: map dkim invalid and tempfail to permerror and temperror
- fix: record a dmarc_httpd error reply as an error
- fix: leave out a null or address-literal envelope domain
- fix: an spf plugin skip doesn't hide the rspamd and SA results
- fix: add header.from to Authentication-Results (RFC 7489 §11.2)
- ci: use the shared prettier, coverage, and macos workflows
- dep: @haraka/test-fixtures 2

### [1.1.1] - 2026-12-01

- fix: drop a DMARC reply for an ended message
- fix: use a new connection for each request
- fix: warn on and replace an invalid timeout
- chore: register the data_post hook
- doc(README): write IPv6 hosts without brackets
- doc(CHANGELOG): URL fixes

### [1.1.0] - 2026-12-01

- dep: use @haraka/email-address
- dep: require node >= 22
- feat: add [main] timeout, default 10s
- fix: apply host & port changes on config reload
- fix: default host to 127.0.0.1 in dmarc-perl.ini
- fix: harden the Mail::DMARC request
- test: migrate from mocha to node:test
- chore: adopt prettier, qlty
- ci: use shared haraka workflows, add release
- doc(README): document config, usage & badges

### [1.0.4] - 2026-12-01

- fix(rspamd): report each DKIM signature under its own d= domain
- fix: send the raw From header to Mail::DMARC, not the RFC 2047 decoded one
- fix: send every From header, so Mail::DMARC evaluates each author domain
- fix(spamassassin): trust DKIM_VALID_AU only when the From has one author
- fix: use rspamd & SpamAssassin DKIM results only when the dkim plugin has none
- fix: match whole SpamAssassin test names, and skip SPF results for a null sender

### 1.0.3 - 2023-02-23

- ci: test against node 14 & 16

### 1.0.2 - 2020-07-29

- ci: test against node 10,12,14
- ci: replace Travis & AppVeyor testing with GitHub workflows

### 1.0.1 - 2019-04-02

- get SPF & DKIM results from rspamd & spamassassin

### 1.0.0 - 2019-04-01

- initial release

[1.0.3]: https://github.com/haraka/haraka-plugin-dmarc-perl/releases/tag/1.0.3
[1.0.4]: https://github.com/haraka/haraka-plugin-dmarc-perl/releases/tag/v1.0.4
[1.1.0]: https://github.com/haraka/haraka-plugin-dmarc-perl/releases/tag/v1.1.0
[1.1.1]: https://github.com/haraka/haraka-plugin-dmarc-perl/releases/tag/v1.1.1
[2.0.0]: https://github.com/haraka/haraka-plugin-dmarc-perl/releases/tag/v2.0.0
