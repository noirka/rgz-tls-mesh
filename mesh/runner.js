'use strict';

const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const { postJson } = require('../core/httpJson');

const TOPOLOGY_PATH = path.join(__dirname, 'topology.json');
const rawTopology = fs.readFileSync(TOPOLOGY_PATH, 'utf8').replace(/^\uFEFF/, '');
const topology = JSON.parse(rawTopology);

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function run() {
  const procs = [];

  const ca = spawn(process.execPath, ['ca/server.js'], {
    stdio: 'inherit',
    env: { ...process.env, CA_PORT: '4001' }
  });
  procs.push(ca);
  await wait(900);

  for (const nodeId of Object.keys(topology.nodes)) {
    const p = spawn(process.execPath, ['mesh/node.js'], {
      stdio: 'inherit',
      env: { ...process.env, NODE_ID: nodeId }
    });
    procs.push(p);
  }
  await wait(1600);

  const n1Url = `http://${topology.nodes.N1.host}:${topology.nodes.N1.port}`;
  const n6Url = `http://${topology.nodes.N6.host}:${topology.nodes.N6.port}`;

  await postJson(`${n1Url}/mesh/handshake/initiate`, { targetId: 'N2' });
  await postJson(`${n6Url}/mesh/handshake/initiate`, { targetId: 'N4' });

  await postJson(`${n1Url}/mesh/broadcast`, {
    origin: 'N1',
    type: 'chat',
    text: 'Mesh broadcast тест із N1 до всіх 6 вузлів'
  });

  const samplePath = path.join(__dirname, '..', 'sample.txt');
  const rawSample = fs.readFileSync(samplePath, 'utf8').replace(/^\uFEFF/, '');
  await postJson(`${n1Url}/mesh/broadcast`, {
    origin: 'N1',
    type: 'file',
    filename: 'sample.txt',
    content: rawSample
  });

  await wait(1500);

  for (const p of procs) {
    p.kill();
  }
  process.exit(0);
}

run().catch((err) => {
  console.error('[Runner] ERROR:', err.message);
  process.exit(1);
});