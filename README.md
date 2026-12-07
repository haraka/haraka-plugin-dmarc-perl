# haraka-plugin-dmarc-perl

[![Test][ci-img]][ci-url] [![Cover][cov-img]][cov-url] [![Qlty][qlty-img]][qlty-url]

DMARC validates incoming messages with the [Mail::DMARC](https://metacpan.org/pod/Mail::DMARC) HTTP service.

## SYNOPSIS

- Install Mail::DMARC v2.20261030 or newer. [Example](https://github.com/msimerson/Mail-Toaster-6/blob/master/provision/mail_dmarc.sh)
- Run `dmarc_httpd`, which ships with Mail::DMARC.
- Configure `dmarc-perl.ini` to point at the Mail::DMARC HTTP service.
- Enable this plugin in Haraka's `config/plugins` file.

## INSTALL

```sh
cd /path/to/local/haraka
npm install haraka-plugin-dmarc-perl
echo "dmarc-perl" >> config/plugins
service haraka restart
```

### Configuration

Copy the config file into your Haraka config dir to change it:

```sh
cp node_modules/haraka-plugin-dmarc-perl/config/dmarc-perl.ini config/dmarc-perl.ini
$EDITOR config/dmarc-perl.ini
```

- `[main] host`: the `dmarc_httpd` hostname or IP. Write IPv6 addresses without brackets (`::1`). Default: `127.0.0.1`
- `[main] port`: the `dmarc_httpd` port. Default: `8080`
- `[main] timeout`: seconds without activity before the request is abandoned. Default: `10`

## USAGE

In `data_post`, the plugin sends the connecting IP, envelope, raw From header(s), and DKIM & SPF results to `dmarc_httpd`. It takes DKIM results from the [dkim](https://github.com/haraka/haraka-plugin-dkim) plugin, falling back to [rspamd](https://github.com/haraka/haraka-plugin-rspamd) and then [spamassassin](https://github.com/haraka/haraka-plugin-spamassassin). SPF results come from the [spf](https://github.com/haraka/haraka-plugin-spf) plugin, with the same fallbacks. Run those plugins before this one.

The verdict is added to `Authentication-Results`, with `header.from` when the message has a single author, and to the transaction results (`dmarc`, `disposition`, `dkim`, `spf`, `pass`/`fail`). An error, including one `dmarc_httpd` reports when it can't validate a message, is recorded as the transaction result `err`. The plugin does not reject messages.

<!-- leave these buried at the bottom of the document -->

[ci-img]: https://github.com/haraka/haraka-plugin-dmarc-perl/actions/workflows/ci.yml/badge.svg
[ci-url]: https://github.com/haraka/haraka-plugin-dmarc-perl/actions/workflows/ci.yml
[cov-img]: https://codecov.io/github/haraka/haraka-plugin-dmarc-perl/coverage.svg
[cov-url]: https://codecov.io/github/haraka/haraka-plugin-dmarc-perl
[qlty-img]: https://qlty.sh/gh/haraka/projects/haraka-plugin-dmarc-perl/maintainability.svg
[qlty-url]: https://qlty.sh/gh/haraka/projects/haraka-plugin-dmarc-perl
