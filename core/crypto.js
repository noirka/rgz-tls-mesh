'use strict';

const crypto = require('crypto');

function generateRandomHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function generateRsaKeyPair(modulusLength = 2048) {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
}

function signPayload(payloadObj, privateKeyPem) {
  const data = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  return crypto.sign('sha256', data, privateKeyPem).toString('base64');
}

function verifyPayloadSignature(payloadObj, signatureBase64, publicKeyPem) {
  const data = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  return crypto.verify(
    'sha256',
    data,
    publicKeyPem,
    Buffer.from(signatureBase64, 'base64')
  );
}

function encryptPremaster(premasterHex, serverPublicKeyPem) {
  const buf = Buffer.from(premasterHex, 'utf8');
  return crypto.publicEncrypt(
    {
      key: serverPublicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256'
    },
    buf
  ).toString('base64');
}

function decryptPremaster(encryptedBase64, serverPrivateKeyPem) {
  const buf = Buffer.from(encryptedBase64, 'base64');
  return crypto.privateDecrypt(
    {
      key: serverPrivateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256'
    },
    buf
  ).toString('utf8');
}

function deriveSessionKey(clientRandom, serverRandom, premaster) {
  const info = Buffer.from('rgz-tls-mesh-session-key', 'utf8');
  const salt = Buffer.from(`${clientRandom}:${serverRandom}`, 'utf8');
  const ikm = Buffer.from(premaster, 'utf8');
  const derived = crypto.hkdfSync('sha256', ikm, salt, info, 32);
  return Buffer.from(derived);
}

function encryptAesGcm(plaintext, sessionKey) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv);
  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(plaintext, 'utf8')),
    cipher.final()
  ]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: encrypted.toString('base64')
  };
}

function decryptAesGcm(packet, sessionKey) {
  const iv = Buffer.from(packet.iv, 'base64');
  const tag = Buffer.from(packet.tag, 'base64');
  const ciphertext = Buffer.from(packet.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', sessionKey, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

module.exports = {
  generateRandomHex,
  generateRsaKeyPair,
  signPayload,
  verifyPayloadSignature,
  encryptPremaster,
  decryptPremaster,
  deriveSessionKey,
  encryptAesGcm,
  decryptAesGcm
};