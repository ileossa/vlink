const fs = require('fs');
const path = require('path');

const shimPath = path.join(__dirname, '..', 'build', 'worker', 'shim.mjs');
const shimContent = `import wasmModule from "./vlink_bg.wasm";
import { initSync, fetch as wasmFetch, scheduled as wasmScheduled } from "./vlink.js";

let initialized = false;

function ensureInit() {
  if (!initialized) {
    initSync({ module: wasmModule });
    initialized = true;
  }
}

export default {
  async fetch(req, env, ctx) {
    ensureInit();
    return await wasmFetch(req, env, ctx);
  },
  async scheduled(event, env, ctx) {
    ensureInit();
    return await wasmScheduled(event, env, ctx);
  }
};
`;

fs.writeFileSync(shimPath, shimContent, 'utf8');
console.log('✓ shim.mjs written to build/worker/shim.mjs');
