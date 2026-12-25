'use strict';

const crypto = require('crypto');

function computeChecksum(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);
}

function fragmentPayload(input, mtuBytes = 128) {
  const rawBuffer = Buffer.isBuffer(input)
    ? input
    : Buffer.from(String(input), 'utf8');

  const transferId = crypto.randomBytes(6).toString('hex');
  const overheadEstimate = 96;
  const maxChunkBytes = Math.max(16, mtuBytes - overheadEstimate);

  const chunks = [];
  const totalChunks = Math.max(1, Math.ceil(rawBuffer.length / maxChunkBytes));

  for (let i = 0; i < totalChunks; i += 1) {
    const start = i * maxChunkBytes;
    const end = Math.min(rawBuffer.length, start + maxChunkBytes);
    const slice = rawBuffer.subarray(start, end);

    chunks.push({
      transferId,
      index: i,
      total: totalChunks,
      checksum: computeChecksum(slice),
      dataBase64: slice.toString('base64')
    });
  }

  return {
    transferId,
    totalBytes: rawBuffer.length,
    mtuBytes,
    maxChunkBytes,
    totalChunks,
    chunks
  };
}

class ReassemblyBuffer {
  constructor() {
    this.transfers = new Map();
  }

  addChunk(chunk) {
    if (!chunk || !chunk.transferId || typeof chunk.index !== 'number') {
      throw new Error('Malformed radio fragment');
    }

    const slice = Buffer.from(chunk.dataBase64 || '', 'base64');
    const actualChecksum = computeChecksum(slice);
    if (actualChecksum !== chunk.checksum) {
      throw new Error(
        `Checksum mismatch on ${chunk.transferId}#${chunk.index}`
      );
    }

    let entry = this.transfers.get(chunk.transferId);
    if (!entry) {
      entry = {
        total: chunk.total,
        parts: new Map(),
        receivedAt: Date.now()
      };
      this.transfers.set(chunk.transferId, entry);
    }

    entry.parts.set(chunk.index, slice);

    if (entry.parts.size < entry.total) {
      return null;
    }

    const ordered = [];
    for (let i = 0; i < entry.total; i += 1) {
      if (!entry.parts.has(i)) {
        return null;
      }
      ordered.push(entry.parts.get(i));
    }

    this.transfers.delete(chunk.transferId);
    return Buffer.concat(ordered);
  }
}

module.exports = {
  computeChecksum,
  fragmentPayload,
  ReassemblyBuffer
};