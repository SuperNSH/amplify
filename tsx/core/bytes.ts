// Byte helpers that need no TextEncoder, atob or Buffer, which not every runtime has.

export function utf8(text: string): Uint8Array {
  const out: number[] = [];
  for (const char of text) {
    const point = char.codePointAt(0) as number;
    if (point < 0x80) out.push(point);
    else if (point < 0x800) out.push(0xc0 | (point >> 6), 0x80 | (point & 63));
    else if (point < 0x10000) out.push(0xe0 | (point >> 12), 0x80 | ((point >> 6) & 63), 0x80 | (point & 63));
    else {
      out.push(0xf0 | (point >> 18), 0x80 | ((point >> 12) & 63), 0x80 | ((point >> 6) & 63), 0x80 | (point & 63));
    }
  }
  return new Uint8Array(out);
}

export function utf8Decode(bytes: Uint8Array): string {
  let out = "";
  for (let at = 0; at < bytes.length; ) {
    const byte = bytes[at];
    const extra = byte >= 0xf0 ? 3 : byte >= 0xe0 ? 2 : byte >= 0xc0 ? 1 : 0;
    let point = extra === 0 ? byte : byte & (0x3f >> extra);
    for (let i = 1; i <= extra; i++) point = (point << 6) | (bytes[at + i] & 63);
    out += String.fromCodePoint(point);
    at += extra + 1;
  }
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export function fromHex(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let at = 0; at < out.length; at++) out[at] = parseInt(hex.slice(at * 2, at * 2 + 2), 16);
  return out;
}

const STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function base64Encode(bytes: Uint8Array, urlSafe = false): string {
  const table = urlSafe ? URL_SAFE : STANDARD;
  let out = "";
  for (let at = 0; at < bytes.length; at += 3) {
    const n = (bytes[at] << 16) | ((bytes[at + 1] ?? 0) << 8) | (bytes[at + 2] ?? 0);
    out += table[(n >> 18) & 63] + table[(n >> 12) & 63];
    out += at + 1 < bytes.length ? table[(n >> 6) & 63] : urlSafe ? "" : "=";
    out += at + 2 < bytes.length ? table[n & 63] : urlSafe ? "" : "=";
  }
  return out;
}

/** Standard or URL-safe, padded or not; null for anything else. */
export function base64Decode(text: string): Uint8Array | null {
  const clean = text.replace(/=+$/, "");
  if (clean.length % 4 === 1) return null;
  const out: number[] = [];
  let bits = 0;
  let pending = 0;
  for (const char of clean) {
    let value = STANDARD.indexOf(char);
    if (value < 0) value = URL_SAFE.indexOf(char);
    if (value < 0) return null;
    bits = (bits << 6) | value;
    pending += 6;
    if (pending >= 8) {
      pending -= 8;
      out.push((bits >> pending) & 0xff);
    }
  }
  return new Uint8Array(out);
}
