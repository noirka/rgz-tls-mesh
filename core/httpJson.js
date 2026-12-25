'use strict';

const http = require('http');

function postJson(urlStr, payload) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr);
    const body = Buffer.from(JSON.stringify(payload), 'utf8');

    const req = http.request(
      {
        hostname: url.hostname,
        port: Number(url.port || 80),
        path: `${url.pathname}${url.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': body.length
        }
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let data = {};
          try {
            data = raw ? JSON.parse(raw) : {};
          } catch (err) {
            return reject(err);
          }
          if (res.statusCode < 200 || res.statusCode >= 300) {
            return reject(new Error(`${urlStr} failed (${res.statusCode}): ${JSON.stringify(data)}`));
          }
          resolve(data);
        });
      }
    );

    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

module.exports = { postJson };