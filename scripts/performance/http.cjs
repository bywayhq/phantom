'use strict';

const http = require('node:http');
const [url, size, count] = process.argv.slice(2).map((value, i) => i ? Number(value) : value);

function read() {
  return new Promise((resolve, reject) => {
    http.get(url, response => {
      const chunks = [];
      response.on('error', reject);
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        if (response.statusCode !== 200 || Buffer.concat(chunks).length !== size) {
          reject(new Error('unexpected response'));
        } else {
          resolve();
        }
      });
    }).on('error', reject);
  });
}

async function run() {
  for (let i = 0; i < count; i++) {
    const start = process.hrtime.bigint();
    await read();
    console.log(Number(process.hrtime.bigint() - start));
  }
}
run().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
