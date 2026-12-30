import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { deriveAddress, keccak256, showAddress } from "./derive.mjs";

const calls = {
  fetch: 0,
  storage: 0,
  indexedDB: 0,
  websocket: 0,
  clipboard: 0,
};

globalThis.fetch = () => {
  calls.fetch += 1;
  throw new Error("fetch");
};
globalThis.localStorage = {
  setItem() {
    calls.storage += 1;
  },
  getItem() {
    calls.storage += 1;
    return null;
  },
};
globalThis.sessionStorage = globalThis.localStorage;
globalThis.indexedDB = {
  open() {
    calls.indexedDB += 1;
    throw new Error("indexedDB");
  },
};
globalThis.WebSocket = class {
  constructor() {
    calls.websocket += 1;
    throw new Error("websocket");
  }
};
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  value: {
    clipboard: {
      writeText() {
        calls.clipboard += 1;
      },
      write() {
        calls.clipboard += 1;
      },
    },
  },
});

const empty = keccak256(new Uint8Array());
assert.equal(
  Buffer.from(empty).toString("hex"),
  "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
);

const fixture = JSON.parse(readFileSync(new URL("../fixtures/leansphincs.json", import.meta.url)));
const verifier = "0x00000000000000000000000000000000000081a3";
const derived = deriveAddress(verifier, fixture.keys[0].pk);
assert.equal(derived, fixture.account_a);

assert.throws(() => showAddress(verifier, fixture.keys[0].pk, { chainId: 1 }));
const shown = showAddress(verifier, fixture.keys[0].pk, { chainId: 702633016, deploymentVerified: true });
assert.equal(shown, fixture.account_a);

assert.equal(calls.fetch, 0);
assert.equal(calls.storage, 0);
assert.equal(calls.indexedDB, 0);
assert.equal(calls.websocket, 0);
assert.equal(calls.clipboard, 0);
console.log("derive isolation ok");
