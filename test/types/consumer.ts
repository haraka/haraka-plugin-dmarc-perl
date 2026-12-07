import * as dmarc from 'haraka-plugin-dmarc-perl'
import type { DmarcReply } from 'haraka-plugin-dmarc-perl'

const hooks: Array<(...args: any[]) => unknown> = [
  dmarc.register,
  dmarc.check_dmarc,
]

const reply: Promise<DmarcReply> = dmarc.getJSON.call(
  { cfg: { main: { host: '127.0.0.1', port: 8080, timeout: 10 } } },
  '{}',
)

const body: Promise<string> = dmarc.assemble_HTTP_POST.call({}, {})

// @ts-expect-error the POST body is a JSON string
dmarc.getJSON.call({}, { source_ip: '192.0.2.1' })

export { hooks, reply, body }
