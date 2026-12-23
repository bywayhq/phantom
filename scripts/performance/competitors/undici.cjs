'use strict';

const { Client } = require('undici');
const [url, size, count] = process.argv.slice(2);
const { origin, pathname } = new URL(url);

async function run() {
  const client = new Client(origin);
  try {
    for (let i = 0; i < Number(count); i++) {
      const start = process.hrtime.bigint();
      const response = await client.request({ method: 'GET', path: pathname });
      const bytes = await response.body.bytes();
      if (response.statusCode !== 200 || bytes.length !== Number(size)) {
        throw new Error('unexpected response');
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
