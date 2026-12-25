'use strict';

const fs = require('fs');
const path = require('path');
const {
  generateRandomHex,
  encryptPremaster,
  deriveSessionKey,
  encryptAesGcm,
  decryptAesGcm
} = require('../core/crypto');
const { postJson } = require('../core/httpJson');

const SERVER_URL = process.env.BASIC_URL || 'http://127.0.0.1:4101';
const CA_URL = process.env.CA_URL || 'http://127.0.0.1:4001';

async function run() {
  const clientRandom = generateRandomHex(32);
  console.log('[BasicClient] 1. ClientHello:', clientRandom.slice(0, 16) + '...');

  const hello = await postJson(`${SERVER_URL}/handshake/hello`, { clientRandom });
  const { sessionId, serverRandom, certificate } = hello;
  console.log('[BasicClient] 2. ServerHello received, cert serial:', certificate.serial);

  const verify = await postJson(`${CA_URL}/verify-cert`, { certificate });
  if (!verify.valid) {
    throw new Error(`Certificate rejected by CA: ${verify.reason}`);
  }
  console.log('[BasicClient] 3. CA verified cert for:', verify.commonName);

  const premaster = generateRandomHex(32);
  const encryptedPremaster = encryptPremaster(premaster, certificate.publicKeyPem);
  await postJson(`${SERVER_URL}/handshake/premaster`, { sessionId, encryptedPremaster });
  console.log('[BasicClient] 4. Premaster encrypted & sent');

  const sessionKey = deriveSessionKey(clientRandom, serverRandom, premaster);
  console.log('[BasicClient] 5. Session key derived (AES-256-GCM)');

  const clientFinished = encryptAesGcm('READY', sessionKey);
  const finishedRes = await postJson(`${SERVER_URL}/handshake/finished`, {
    sessionId,
    clientFinished
  });
  const serverMsg = decryptAesGcm(finishedRes.serverFinished, sessionKey);
  if (serverMsg !== 'READY') {
    throw new Error('Server finished check failed');
  }
  console.log('[BasicClient] 6-7. Handshake finished, secure channel active');

  const msgEnvelope = encryptAesGcm(
    JSON.stringify({ type: 'chat', text: 'Привіт із захищеного каналу РГР!' }),
    sessionKey
  );
  const ack1 = await postJson(`${SERVER_URL}/channel/send`, { sessionId, envelope: msgEnvelope });
  console.log('[BasicClient] Chat ACK:', decryptAesGcm(ack1.ack, sessionKey));

  const samplePath = path.join(__dirname, '..', 'sample.txt');
  const fileContent = fs.readFileSync(samplePath, 'utf8');
  const fileEnvelope = encryptAesGcm(
    JSON.stringify({ type: 'file', filename: 'sample.txt', content: fileContent }),
    sessionKey
  );
  const ack2 = await postJson(`${SERVER_URL}/channel/send`, { sessionId, envelope: fileEnvelope });
  console.log('[BasicClient] File ACK:', decryptAesGcm(ack2.ack, sessionKey));
}

run().catch((err) => {
  console.error('[BasicClient] ERROR:', err.message);
  process.exit(1);
});