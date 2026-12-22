'use strict';

const { Client } = require(process.env.PHANTOM_NODE);
const [url, size, count] = process.argv.slice(2);
async function run() {
  const client = Client.browser('chrome-154-windows', { protocol: 'http1' });
  try {
    for (let i = 0; i < Number(count); i++) {
      const start = process.hrtime.bigint();
      const response = await client.get(url);
      try {
        const body = await response.bytes(Number(size));
        if (response.status !== 200 || body.length !== Number(size)) {
          throw new Error('unexpected response');
        }
      } finally {
        response.close();
      }
      console.log(Number(process.hrtime.bigint() - start));
    }
  } finally {
    await client.close();
  }
}
run().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
