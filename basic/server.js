'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const {
  generateRandomHex,
  generateRsaKeyPair,
  decryptPremaster,
  deriveSessionKey,
  encryptAesGcm,
  decryptAesGcm
} = require('../core/crypto');
const { postJson } = require('../core/httpJson');

const PORT = Number(process.env.BASIC_PORT || 4101);
const HOST = process.env.BASIC_HOST || '127.0.0.1';
const CA_URL = process.env.CA_URL || 'http://127.0.0.1:4001';
const OUT_DIR = path.join(__dirname, '..', 'received');

const serverKeys = generateRsaKeyPair(2048);
const sessions = new Map();
let serverCert = null;

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

async function requestCertFromCa() {
  const data = await postJson(`${CA_URL}/sign-cert`, {
    commonName: 'basic-tls-server',
    publicKeyPem: serverKeys.publicKey,
    ttlSec: 3600
  });
  if (!data.certificate) {
    throw new Error(`CA sign-cert failed: ${JSON.stringify(data)}`);
  }
  serverCert = data.certificate;
  console.log(`[BasicServer] Cert issued by CA, serial=${serverCert.serial}`);
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'POST' && req.url === '/handshake/hello') {
      const { clientRandom } = await readJson(req);
      if (!clientRandom) {
        return sendJson(res, 400, { error: 'clientRandom is required' });
      }
      if (!serverCert) {
        await requestCertFromCa();
      }

      const sessionId = generateRandomHex(12);
      const serverRandom = generateRandomHex(32);

      sessions.set(sessionId, {
        clientRandom,
        serverRandom,
        premaster: null,
        sessionKey: null,
        established: false
      });

      return sendJson(res, 200, {
        sessionId,
        serverRandom,
        certificate: serverCert,
        caUrl: CA_URL
      });
    }

    if (req.method === 'POST' && req.url === '/handshake/premaster') {
      const { sessionId, encryptedPremaster } = await readJson(req);
      const session = sessions.get(sessionId);
      if (!session) {
        return sendJson(res, 404, { error: 'Unknown sessionId' });
      }

      const premaster = decryptPremaster(encryptedPremaster, serverKeys.privateKey);
      const sessionKey = deriveSessionKey(
        session.clientRandom,
        session.serverRandom,
        premaster
      );

      session.premaster = premaster;
      session.sessionKey = sessionKey;

      return sendJson(res, 200, { ok: true, keyDerived: true });
    }

    if (req.method === 'POST' && req.url === '/handshake/finished') {
      const { sessionId, clientFinished } = await readJson(req);
      const session = sessions.get(sessionId);
      if (!session || !session.sessionKey) {
        return sendJson(res, 400, { error: 'Session key not ready' });
      }

      const clientMsg = decryptAesGcm(clientFinished, session.sessionKey);
      if (clientMsg !== 'READY') {
        return sendJson(res, 400, { error: 'Invalid client finished payload' });
      }

      session.established = true;
      const serverFinished = encryptAesGcm('READY', session.sessionKey);

      console.log(`[BasicServer] Handshake completed for session ${sessionId}`);
      return sendJson(res, 200, { serverFinished });
    }

    if (req.method === 'POST' && req.url === '/channel/send') {
      const { sessionId, envelope } = await readJson(req);
      const session = sessions.get(sessionId);
      if (!session || !session.established) {
        return sendJson(res, 403, { error: 'Handshake not completed' });
      }

      const decryptedJson = decryptAesGcm(envelope, session.sessionKey);
      const payload = JSON.parse(decryptedJson);

      fs.mkdirSync(OUT_DIR, { recursive: true });
      if (payload.type === 'file') {
        const safeName = path.basename(payload.filename || 'received.txt');
        const outPath = path.join(OUT_DIR, `basic_${safeName}`);
        fs.writeFileSync(outPath, payload.content, 'utf8');
        console.log(`[BasicServer] Saved file to ${outPath} (${payload.content.length} chars)`);
      } else {
        console.log(`[BasicServer] Message: ${payload.text}`);
      }

      const ack = encryptAesGcm(
        JSON.stringify({ received: true, type: payload.type }),
        session.sessionKey
      );
      return sendJson(res, 200, { ack });
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    return sendJson(res, 500, { error: err.message });
  }
});

server.listen(PORT, HOST, async () => {
  console.log(`[BasicServer] Listening on http://${HOST}:${PORT}`);
  try {
    await requestCertFromCa();
  } catch (err) {
    console.warn(`[BasicServer] CA not reachable yet: ${err.message}`);
  }
});