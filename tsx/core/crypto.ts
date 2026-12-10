// The nsh runtime's node-style crypto module: synchronous SHA-256 and HMAC.

interface Digest {
  update(data: Uint8Array): Digest;
  digest(): ArrayBuffer | Uint8Array;
}

// lib.dom's Crypto has no createHash; the nsh runtime's global crypto does.
interface NodeStyleCrypto {
  createHash(algorithm: "sha256"): Digest;
  createHmac(algorithm: "sha256", key: Uint8Array): Digest;
}

function runtime(): NodeStyleCrypto {
  return globalThis.crypto as unknown as NodeStyleCrypto;
}

function bytesOf(digest: ArrayBuffer | Uint8Array): Uint8Array {
  return new Uint8Array(digest);
}

export function sha256(data: Uint8Array): Uint8Array {
  return bytesOf(runtime().createHash("sha256").update(data).digest());
}

export function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return bytesOf(runtime().createHmac("sha256", key).update(data).digest());
}
