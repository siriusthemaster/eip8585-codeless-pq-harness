// Local EIP-8585 address derivation. No network, storage, or clipboard access.
// address = keccak256(0x50 || verifier || key)[12:]

const MAGIC = 0x50;

function toBytes(hex) {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("odd hex");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(bytes) {
  return "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// Compact Keccak-256. Matches Ethereum keccak, not NIST SHA3.
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

function rotl(x, n) {
  n = BigInt(n);
  return ((x << n) | (x >> (64n - n))) & 0xffffffffffffffffn;
}

function keccakF(st) {
  for (let round = 0; round < 24; round++) {
    const c = new Array(5);
    for (let x = 0; x < 5; x++) c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 5; y++) st[x + 5 * y] ^= d;
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(st[x + 5 * y], ROT[x][y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        st[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
      }
    }
    st[0] ^= RC[round];
  }
}

export function keccak256(bytes) {
  const rate = 136;
  const st = new Array(25).fill(0n);
  const buf = new Uint8Array(bytes);
  let offset = 0;
  while (offset + rate <= buf.length) {
    for (let i = 0; i < rate; i++) {
      st[Math.floor(i / 8)] ^= BigInt(buf[offset + i]) << BigInt(8 * (i % 8));
    }
    keccakF(st);
    offset += rate;
  }
  const last = new Uint8Array(rate);
  last.set(buf.subarray(offset));
  last[buf.length - offset] ^= 0x01;
  last[rate - 1] ^= 0x80;
  for (let i = 0; i < rate; i++) {
    st[Math.floor(i / 8)] ^= BigInt(last[i]) << BigInt(8 * (i % 8));
  }
  keccakF(st);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((st[Math.floor(i / 8)] >> BigInt(8 * (i % 8))) & 0xffn);
  return out;
}

export function deriveAddress(verifierHex, keyHex) {
  const verifier = toBytes(verifierHex);
  const key = toBytes(keyHex);
  if (verifier.length !== 20) throw new Error("verifier");
  if (key.length < 32 || key.length > 64) throw new Error("key");
  const pre = new Uint8Array(1 + 20 + key.length);
  pre[0] = MAGIC;
  pre.set(verifier, 1);
  pre.set(key, 21);
  return toHex(keccak256(pre).subarray(12));
}

export function showAddress(verifierHex, keyHex, chain) {
  if (!chain || chain.chainId == null || chain.deploymentVerified !== true) {
    throw new Error("chain and deployment config are not verified");
  }
  return deriveAddress(verifierHex, keyHex);
}
