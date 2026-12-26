'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const {
  generateRandomHex,
  generateRsaKeyPair,
  encryptPremaster,
  decryptPremaster,
  deriveSessionKey,
  encryptAesGcm,
  decryptAesGcm
} = require('../core/crypto');
const { fragmentPayload, ReassemblyBuffer } = require('../core/framing');
const { postJson } = require('../core/httpJson');

const NODE_ID = process.env.NODE_ID;
const TOPOLOGY_PATH =
  process.env.TOPOLOGY_PATH || path.join(__dirname, 'topology.json');
const CA_URL = process.env.CA_URL || 'http://127.0.0.1:4001';
const OUT_DIR = path.join(__dirname, '..', 'received');

if (!NODE_ID) {
  console.error('NODE_ID is required');
  process.exit(1);
}

const rawTopology = fs.readFileSync(TOPOLOGY_PATH, 'utf8').replace(/^\uFEFF/, '');
const topology = JSON.parse(rawTopology);
const nodeCfg = topology.nodes[NODE_ID];
if (!nodeCfg) {
  console.error(`Unknown NODE_ID: ${NODE_ID}`);
  process.exit(1);
}

const mtuBytes = Number(process.env.MTU_BYTES || topology.mtuBytes || 128);
const keys = generateRsaKeyPair(2048);

let cert = null;
const peerSessions = new Map();
const seenMessages = new Set();
const reassembly = new ReassemblyBuffer();

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').replace(/^\uFEFF/, '');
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

async function ensureCert() {
  if (cert) return cert;
  const data = await postJson(`${CA_URL}/sign-cert`, {
    commonName: `mesh-node-${NODE_ID}`,
    publicKeyPem: keys.publicKey,
    ttlSec: 3600
  });
  cert = data.certificate;
  return cert;
}

function peerUrl(peerId) {
  const p = topology.nodes[peerId];
  return `http://${p.host}:${p.port}`;
}

async function handshakeWith(targetId) {
  if (targetId === NODE_ID) {
    throw new Error('Cannot handshake with self');
  }
  const baseUrl = peerUrl(targetId);
  const myCert = await ensureCert();

  const clientRandom = generateRandomHex(32);
  const hello = await postJson(`${baseUrl}/mesh/handshake/hello`, {
    from: NODE_ID,
    clientRandom,
    certificate: myCert
  });

  const caVerify = await postJson(`${CA_URL}/verify-cert`, {
    certificate: hello.certificate
  });
  if (!caVerify.valid) {
    throw new Error(`CA rejected ${targetId} cert: ${caVerify.reason}`);
  }

  const premaster = generateRandomHex(32);
  const encryptedPremaster = encryptPremaster(
    premaster,
    hello.certificate.publicKeyPem
  );
  await postJson(`${baseUrl}/mesh/handshake/premaster`, {
    sessionId: hello.sessionId,
    encryptedPremaster
  });

  const sessionKey = deriveSessionKey(
    clientRandom,
    hello.serverRandom,
    premaster
  );

  const clientFinished = encryptAesGcm('READY', sessionKey);
  const fin = await postJson(`${baseUrl}/mesh/handshake/finished`, {
    sessionId: hello.sessionId,
    clientFinished
  });
  if (decryptAesGcm(fin.serverFinished, sessionKey) !== 'READY') {
    throw new Error(`Handshake failed with ${targetId}`);
  }

  peerSessions.set(targetId, {
    peerId: targetId,
    sessionKey,
    established: true
  });

  console.log(`[${NODE_ID}] Handshake OK with ${targetId}`);
  return { peerId: targetId, verifiedCommonName: caVerify.commonName };
}

async function forwardChunkToPeers(peerId, chunkPacket) {
  const baseUrl = peerUrl(peerId);
  await postJson(`${baseUrl}/mesh/chunk`, {
    from: NODE_ID,
    packet: chunkPacket
  });
}

async function broadcastPayload(payloadObj, ttl = 8) {
  const messageId = payloadObj.messageId || generateRandomHex(8);
  seenMessages.add(messageId);

  const fullPayload = { ...payloadObj, messageId, ttl };
  const frag = fragmentPayload(JSON.stringify(fullPayload), mtuBytes);

  const targets = nodeCfg.peers || [];
  for (const peerId of targets) {
    if (!peerSessions.has(peerId)) {
      await handshakeWith(peerId);
    }
    const sess = peerSessions.get(peerId);
    for (const chunk of frag.chunks) {
      const encryptedChunk = encryptAesGcm(JSON.stringify(chunk), sess.sessionKey);
      await forwardChunkToPeers(peerId, {
        messageId,
        ttl,
        envelope: encryptedChunk
      });
    }
  }

  console.log(
    `[${NODE_ID}] Broadcast ${messageId} (${frag.totalChunks} chunks @ MTU=${mtuBytes}) -> [${targets.join(', ')}]`
  );
  return { messageId, totalChunks: frag.totalChunks, peers: targets };
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && req.url === '/mesh/status') {
      return sendJson(res, 200, {
        nodeId: NODE_ID,
        peers: nodeCfg.peers || [],
        sessions: Array.from(peerSessions.keys()),
        mtuBytes
      });
    }

    if (req.method === 'POST' && req.url === '/mesh/handshake/initiate') {
      const { targetId } = await readJson(req);
      const result = await handshakeWith(targetId);
      return sendJson(res, 200, result);
    }

    if (req.method === 'POST' && req.url === '/mesh/handshake/hello') {
      const { from, clientRandom, certificate } = await readJson(req);
      const verify = await postJson(`${CA_URL}/verify-cert`, { certificate });
      if (!verify.valid) {
        return sendJson(res, 403, { error: `Invalid peer cert: ${verify.reason}` });
      }

      const myCert = await ensureCert();
      const sessionId = generateRandomHex(12);
      const serverRandom = generateRandomHex(32);

      peerSessions.set(sessionId, {
        peerId: from,
        clientRandom,
        serverRandom,
        sessionKey: null,
        established: false
      });

      return sendJson(res, 200, {
        sessionId,
        serverRandom,
        certificate: myCert
      });
    }

    if (req.method === 'POST' && req.url === '/mesh/handshake/premaster') {
      const { sessionId, encryptedPremaster } = await readJson(req);
      const sess = peerSessions.get(sessionId);
      if (!sess) {
        return sendJson(res, 404, { error: 'Session not found' });
      }
      const premaster = decryptPremaster(encryptedPremaster, keys.privateKey);
      sess.sessionKey = deriveSessionKey(
        sess.clientRandom,
        sess.serverRandom,
        premaster
      );
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && req.url === '/mesh/handshake/finished') {
      const { sessionId, clientFinished } = await readJson(req);
      const sess = peerSessions.get(sessionId);
      if (!sess || !sess.sessionKey) {
        return sendJson(res, 400, { error: 'No session key' });
      }
      const msg = decryptAesGcm(clientFinished, sess.sessionKey);
      if (msg !== 'READY') {
        return sendJson(res, 400, { error: 'Bad finished token' });
      }
      sess.established = true;
      peerSessions.set(sess.peerId, {
        peerId: sess.peerId,
        sessionKey: sess.sessionKey,
        established: true
      });
      const serverFinished = encryptAesGcm('READY', sess.sessionKey);
      return sendJson(res, 200, { serverFinished });
    }

    if (req.method === 'POST' && req.url === '/mesh/broadcast') {
      const body = await readJson(req);
      const info = await broadcastPayload(body, body.ttl ?? 8);
      return sendJson(res, 200, info);
    }

    if (req.method === 'POST' && req.url === '/mesh/chunk') {
      const { from, packet } = await readJson(req);
      const sess = peerSessions.get(from);
      if (!sess || !sess.sessionKey) {
        return sendJson(res, 403, { error: `No active session with ${from}` });
      }

      const chunk = JSON.parse(decryptAesGcm(packet.envelope, sess.sessionKey));
      const assembled = reassembly.addChunk(chunk);

      if (assembled) {
        const payload = JSON.parse(assembled.toString('utf8'));
        const isNew = !seenMessages.has(payload.messageId);
        seenMessages.add(payload.messageId);

        if (isNew) {
          fs.mkdirSync(OUT_DIR, { recursive: true });
          if (payload.type === 'file') {
            const safeName = path.basename(payload.filename || 'mesh.txt');
            const outPath = path.join(OUT_DIR, `mesh_${NODE_ID}_${safeName}`);
            fs.writeFileSync(outPath, payload.content, 'utf8');
            console.log(`[${NODE_ID}] Received file from ${payload.origin} -> ${outPath}`);
          } else {
            console.log(`[${NODE_ID}] Broadcast from ${payload.origin}: ${payload.text}`);
          }

          if (payload.ttl > 1) {
            const nextPeers = (nodeCfg.peers || []).filter((p) => p !== from);
            for (const nextId of nextPeers) {
              if (!peerSessions.has(nextId)) {
                await handshakeWith(nextId);
              }
              const nextSess = peerSessions.get(nextId);
              const nextPayload = { ...payload, ttl: payload.ttl - 1 };
              const frag = fragmentPayload(JSON.stringify(nextPayload), mtuBytes);
              for (const ch of frag.chunks) {
                const env = encryptAesGcm(JSON.stringify(ch), nextSess.sessionKey);
                await forwardChunkToPeers(nextId, {
                  messageId: payload.messageId,
                  ttl: nextPayload.ttl,
                  envelope: env
                });
              }
            }
          }
        }
      }

      return sendJson(res, 200, { ok: true });
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    return sendJson(res, 500, { error: err.message });
  }
});

server.listen(nodeCfg.port, nodeCfg.host, async () => {
  console.log(`[${NODE_ID}] Listening on http://${nodeCfg.host}:${nodeCfg.port}`);
  try {
    await ensureCert();
  } catch (err) {
    console.warn(`[${NODE_ID}] CA pending: ${err.message}`);
  }
});