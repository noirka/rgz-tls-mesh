'use strict';

const http = require('http');
const crypto = require('crypto');
const {
  generateRsaKeyPair,
  signPayload,
  verifyPayloadSignature
} = require('../core/crypto');

const PORT = Number(process.env.CA_PORT || 4001);
const HOST = process.env.CA_HOST || '127.0.0.1';

const rootKeys = generateRsaKeyPair(2048);
const rootFingerprint = crypto
  .createHash('sha256')
  .update(rootKeys.publicKey)
  .digest('hex');

const issuedCerts = new Map();

function readJsonBody(req) {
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

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && req.url === '/root-ca') {
      return sendJson(res, 200, {
        subject: 'RGZ-Root-CA',
        fingerprintSha256: rootFingerprint,
        publicKeyPem: rootKeys.publicKey
      });
    }

    if (req.method === 'POST' && req.url === '/sign-cert') {
      const { commonName, publicKeyPem, ttlSec = 3600 } = await readJsonBody(req);
      if (!commonName || !publicKeyPem) {
        return sendJson(res, 400, { error: 'commonName and publicKeyPem are required' });
      }

      const now = Date.now();
      const certBody = {
        serial: crypto.randomBytes(8).toString('hex'),
        commonName,
        issuer: 'RGZ-Root-CA',
        publicKeyPem,
        issuedAt: now,
        expiresAt: now + ttlSec * 1000
      };
      const signature = signPayload(certBody, rootKeys.privateKey);
      const certificate = { ...certBody, signature };

      issuedCerts.set(certificate.serial, certificate);
      return sendJson(res, 200, { certificate, rootFingerprint });
    }

    if (req.method === 'POST' && req.url === '/verify-cert') {
      const { certificate } = await readJsonBody(req);
      if (!certificate || !certificate.signature || !certificate.publicKeyPem) {
        return sendJson(res, 200, { valid: false, reason: 'Malformed certificate' });
      }

      const now = Date.now();
      if (certificate.expiresAt && now > certificate.expiresAt) {
        return sendJson(res, 200, { valid: false, reason: 'Certificate expired' });
      }

      const { signature, ...certBody } = certificate;
      const sigOk = verifyPayloadSignature(certBody, signature, rootKeys.publicKey);
      if (!sigOk) {
        return sendJson(res, 200, { valid: false, reason: 'Invalid Root CA signature' });
      }

      return sendJson(res, 200, {
        valid: true,
        commonName: certificate.commonName,
        issuer: certificate.issuer,
        serial: certificate.serial
      });
    }

    return sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    return sendJson(res, 500, { error: err.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[CA] Listening on http://${HOST}:${PORT} | Root SHA-256: ${rootFingerprint.slice(0, 16)}...`);
});