import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-dmarc-perl')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.check_dmarc, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-dmarc-perl')
    const esm = await import('haraka-plugin-dmarc-perl')
    assert.equal(plugin.check_dmarc, esm.check_dmarc)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(
      import('haraka-plugin-dmarc-perl/config/dmarc-perl.ini'),
      {
        code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
      },
    )
  })
})
