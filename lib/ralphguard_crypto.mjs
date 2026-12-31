// Pure Web-Standard JS (zero Node runtime globals) - Cloudflare Workers & Node ESM compatible.
// Implements:
//  1. RFC 7693 BLAKE2b-256 (exact 64-bit BigInt 12-round G mixing)
//  2. FIPS 180-4 SHA-256 + Domain-Separated 0x00/0x01 Merkle Tree
//  3. Canonical Base58 Codec (Alephium P2PKH / P2MPKH / P2SH / P2C / Groupless addresses)
//  4. Alephium BlockFlow 4x4 (16-chain) djb2 + xorByte Shard-Group Derivation

const TEXT_ENCODER = new TextEncoder();

export const ALEPHIUM_GROUPS = 4;
export const ALEPHIUM_CHAINS = 16;
export const ATTO_ALPH_PER_ALPH = 1000000000000000000n;
export const MIN_CONTRACT_DEPOSIT_ATTO = 100000000000000000n; // 0.1 ALPH (Danube/Rhone minimal contract deposit)
export const MIN_UTXO_DUST_ATTO = 1000000000000000n; // 0.001 ALPH minimal UTXO dust floor
export const MIN_GAS_AMOUNT = 20000n;
export const MIN_GAS_PRICE_ATTO = 100000000000n; // 100 Gwei-equivalent (10^11 attoALPH)

export function utf8Bytes(text) {
  return TEXT_ENCODER.encode(String(text));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = String(hex).trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// ---------- RFC 7693 BLAKE2b (digestLen = 32 for BLAKE2b-256) ----------
const MASK64 = 0xffffffffffffffffn;

const BLAKE2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
];

const BLAKE2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
];

function rotr64(x, n) {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

function blake2bG(v, a, b, c, d, x, y) {
  v[a] = (v[a] + v[b] + x) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 32n);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 24n);
  v[a] = (v[a] + v[b] + y) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 16n);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 63n);
}

function readLE64(bytes, offset) {
  let val = 0n;
  for (let i = 7; i >= 0; i -= 1) {
    val = (val << 8n) | BigInt(bytes[offset + i]);
  }
  return val;
}

function blake2bCompress(h, block, tLo, tHi, isLast) {
  const v = new Array(16);
  for (let i = 0; i < 8; i += 1) {
    v[i] = h[i];
    v[i + 8] = BLAKE2B_IV[i];
  }
  v[12] ^= tLo;
  v[13] ^= tHi;
  if (isLast) {
    v[14] ^= MASK64;
  }
  const m = new Array(16);
  for (let i = 0; i < 16; i += 1) {
    m[i] = readLE64(block, i * 8);
  }
  for (let r = 0; r < 12; r += 1) {
    const s = BLAKE2B_SIGMA[r];
    blake2bG(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    blake2bG(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    blake2bG(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    blake2bG(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    blake2bG(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    blake2bG(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    blake2bG(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    blake2bG(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i += 1) {
    h[i] = (h[i] ^ v[i] ^ v[i + 8]) & MASK64;
  }
}

export function blake2bBytes(data, digestLen = 32) {
  if (!Number.isInteger(digestLen) || digestLen < 1 || digestLen > 64) {
    throw new Error("BLAKE2b digestLen must be integer in [1, 64]");
  }
  const msg = data instanceof Uint8Array ? data : utf8Bytes(data);
  const h = [...BLAKE2B_IV];
  h[0] ^= 0x01010000n ^ BigInt(digestLen);

  let offset = 0;
  let totalBytes = 0n;
  const block = new Uint8Array(128);

  if (msg.length === 0) {
    blake2bCompress(h, block, 0n, 0n, true);
  } else {
    while (msg.length - offset > 128) {
      block.set(msg.subarray(offset, offset + 128), 0);
      offset += 128;
      totalBytes += 128n;
      blake2bCompress(h, block, totalBytes & MASK64, totalBytes >> 64n, false);
    }
    block.fill(0);
    const rem = msg.length - offset;
    block.set(msg.subarray(offset), 0);
    totalBytes += BigInt(rem);
    blake2bCompress(h, block, totalBytes & MASK64, totalBytes >> 64n, true);
  }

  const out = new Uint8Array(digestLen);
  for (let i = 0; i < digestLen; i += 1) {
    const word = h[i >> 3];
    out[i] = Number((word >> BigInt((i & 7) * 8)) & 0xffn);
  }
  return out;
}

export function blake2b256Bytes(data) {
  return blake2bBytes(data, 32);
}

export function blake2b256Hex(data) {
  return bytesToHex(blake2b256Bytes(data));
}

// ---------- FIPS 180-4 SHA-256 + Domain-Separated 0x00/0x01 Merkle ----------
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

export function sha256Bytes(data) {
  const msg = data instanceof Uint8Array ? data : utf8Bytes(data);
  const bitLenHi = Math.floor(msg.length / 0x20000000);
  const bitLenLo = (msg.length << 3) >>> 0;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const totalLen = msg.length + 1 + padLen + 8;
  const buf = new Uint8Array(totalLen);
  buf.set(msg, 0);
  buf[msg.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(totalLen - 8, bitLenHi >>> 0, false);
  view.setUint32(totalLen - 4, bitLenLo >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ ((~e) & g)) >>> 0;
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false); ov.setUint32(4, h1, false); ov.setUint32(8, h2, false); ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false); ov.setUint32(20, h5, false); ov.setUint32(24, h6, false); ov.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(data) {
  return bytesToHex(sha256Bytes(data));
}

export function domainLeafHash(payload) {
  const b = payload instanceof Uint8Array ? payload : utf8Bytes(payload);
  const buf = new Uint8Array(1 + b.length);
  buf[0] = 0x00;
  buf.set(b, 1);
  return sha256Bytes(buf);
}

export function domainNodeHash(left, right) {
  const buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 0x01;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256Bytes(buf);
}

export function computeBundleMerkleRoot(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    return bytesToHex(domainLeafHash("EMPTY_BUNDLE"));
  }
  const sorted = [...leaves].map(String).sort();
  let level = sorted.map((s) => domainLeafHash(s));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const l = level[i];
      const r = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(domainNodeHash(l, r));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

// ---------- Canonical Base58 Codec ----------
const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < B58_ALPHABET.length; i += 1) {
  B58_MAP[B58_ALPHABET.charCodeAt(i)] = i;
}

export function base58Encode(bytes) {
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (src.length === 0) return "";
  let zeros = 0;
  while (zeros < src.length && src[zeros] === 0) zeros += 1;
  let num = 0n;
  for (let i = zeros; i < src.length; i += 1) {
    num = (num << 8n) | BigInt(src[i]);
  }
  const chars = [];
  while (num > 0n) {
    const rem = Number(num % 58n);
    num /= 58n;
    chars.push(B58_ALPHABET[rem]);
  }
  for (let i = 0; i < zeros; i += 1) chars.push("1");
  return chars.reverse().join("");
}

export function base58Decode(str) {
  const s = String(str).trim();
  if (s.length === 0) throw new Error("Empty Base58 string");
  let zeros = 0;
  while (zeros < s.length && s[zeros] === "1") zeros += 1;
  let num = 0n;
  for (let i = zeros; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code >= 128 || B58_MAP[code] === -1) {
      throw new Error(`Invalid Base58 character '${s[i]}' at index ${i}`);
    }
    num = num * 58n + BigInt(B58_MAP[code]);
  }
  const body = [];
  while (num > 0n) {
    body.push(Number(num & 0xffn));
    num >>= 8n;
  }
  body.reverse();
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}

// ---------- Alephium BlockFlow djb2 + xorByte + Address Codec ----------
export function djb2Hash(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : utf8Bytes(bytes);
  let hash = 5381;
  for (let i = 0; i < arr.length; i += 1) {
    const signedByte = arr[i] > 127 ? arr[i] - 256 : arr[i];
    hash = (((hash << 5) + hash) + signedByte) | 0;
  }
  return hash | 1;
}

export function xorByte(intVal) {
  const b0 = (intVal >> 24) & 0xff;
  const b1 = (intVal >> 16) & 0xff;
  const b2 = (intVal >> 8) & 0xff;
  const b3 = intVal & 0xff;
  return (b0 ^ b1 ^ b2 ^ b3) & 0xff;
}

export function deriveShardGroupFromHash32(hash32) {
  if (!(hash32 instanceof Uint8Array) || hash32.length !== 32) {
    throw new Error("Expected 32-byte hash");
  }
  return xorByte(djb2Hash(hash32)) % ALEPHIUM_GROUPS;
}

export function blockflowChainIndex(fromGroup, toGroup) {
  if (
    !Number.isInteger(fromGroup) || !Number.isInteger(toGroup) ||
    fromGroup < 0 || fromGroup >= ALEPHIUM_GROUPS ||
    toGroup < 0 || toGroup >= ALEPHIUM_GROUPS
  ) {
    throw new Error(`Invalid BlockFlow group pair (${fromGroup}, ${toGroup})`);
  }
  return fromGroup * ALEPHIUM_GROUPS + toGroup;
}

// Address type tags per Alephium protocol:
// 0x00 = P2PKH (1 + 32 bytes), 0x01 = P2MPKH, 0x02 = P2SH (1 + 32 bytes),
// 0x03 = P2C Contract (1 + 32 bytes; group = payload[31] % 4), 0x04 = Groupless (Danube)
export function encodeAlephiumAddress(addressType, hash32Bytes) {
  const h = hash32Bytes instanceof Uint8Array ? hash32Bytes : hexToBytes(hash32Bytes);
  if (h.length !== 32) throw new Error("Expected 32-byte payload for address encoding");
  const typeMap = { P2PKH: 0x00, P2SH: 0x02, P2C: 0x03, GROUPLESS: 0x04 };
  const tag = typeMap[String(addressType).toUpperCase()];
  if (tag === undefined) throw new Error(`Unsupported addressType: ${addressType}`);
  const raw = new Uint8Array(33);
  raw[0] = tag;
  raw.set(h, 1);
  return base58Encode(raw);
}

export function inspectAlephiumAddress(address) {
  const rawStr = String(address || "").trim();
  const parts = rawStr.split(":");
  const baseAddr = parts[0];
  const explicitGroup = parts.length === 2 ? Number(parts[1]) : null;
  if (parts.length > 2) {
    return { valid: false, error: "Malformed group suffix in address", address: rawStr };
  }
  let bytes;
  try {
    bytes = base58Decode(baseAddr);
  } catch (err) {
    return { valid: false, error: err.message, address: rawStr };
  }
  if (bytes.length < 33) {
    return { valid: false, error: `Decoded address too short (${bytes.length} bytes)`, address: rawStr };
  }
  const tag = bytes[0];
  const payload = bytes.subarray(1);
  if (tag === 0x00 || tag === 0x02) {
    if (payload.length !== 32) {
      return { valid: false, error: "P2PKH/P2SH payload must be 32 bytes", address: rawStr };
    }
    const djb = djb2Hash(payload);
    const xb = xorByte(djb);
    const group = xb % ALEPHIUM_GROUPS;
    return {
      valid: true,
      address: rawStr,
      type: tag === 0x00 ? "P2PKH" : "P2SH",
      type_tag: tag,
      is_contract: false,
      groupless: false,
      group,
      djb2_int32: djb,
      xor_byte: xb,
      intra_group_chain_index: blockflowChainIndex(group, group),
      payload_hex: bytesToHex(payload)
    };
  }
  if (tag === 0x03) {
    if (payload.length !== 32) {
      return { valid: false, error: "P2C contract address payload must be 32 bytes", address: rawStr };
    }
    const group = payload[31] % ALEPHIUM_GROUPS;
    return {
      valid: true,
      address: rawStr,
      type: "P2C",
      type_tag: tag,
      is_contract: true,
      groupless: false,
      group,
      last_byte: payload[31],
      intra_group_chain_index: blockflowChainIndex(group, group),
      payload_hex: bytesToHex(payload)
    };
  }
  if (tag === 0x04) {
    if (explicitGroup !== null && (!Number.isInteger(explicitGroup) || explicitGroup < 0 || explicitGroup >= ALEPHIUM_GROUPS)) {
      return { valid: false, error: "Invalid explicit group suffix on groupless address", address: rawStr };
    }
    return {
      valid: true,
      address: rawStr,
      type: "GROUPLESS",
      type_tag: tag,
      is_contract: false,
      groupless: true,
      group: explicitGroup,
      payload_hex: bytesToHex(payload)
    };
  }
  if (tag === 0x01) {
    const firstHash = payload.subarray(1, 33);
    if (firstHash.length !== 32) {
      return { valid: false, error: "Malformed P2MPKH payload", address: rawStr };
    }
    const group = deriveShardGroupFromHash32(firstHash);
    return {
      valid: true,
      address: rawStr,
      type: "P2MPKH",
      type_tag: tag,
      is_contract: false,
      groupless: false,
      group,
      intra_group_chain_index: blockflowChainIndex(group, group),
      payload_hex: bytesToHex(payload)
    };
  }
  return { valid: false, error: `Unknown Alephium address type tag 0x${tag.toString(16)}`, address: rawStr };
}
