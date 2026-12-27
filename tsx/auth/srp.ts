// Cognito's SRP-6a variant (what Amplify JS v6 sends): the 3072-bit RFC 5054
// group, SHA-256, padded-hex hashing and an HKDF-derived claim key.

import { base64Decode, base64Encode, concat, fromHex, toHex, utf8 } from "../core/bytes";
import { hmacSha256, sha256 } from "../core/crypto";
import { AmplifyError } from "../core/error";
import { civilFromDays } from "../core/sigv4";
import { AUTH_CODES } from "./error";
import type { RandomSource } from "./random";

export const N = BigInt(
  "0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);
export const G = 2n;
const PRIVATE_KEY_BYTES = 128;
const HKDF_INFO = concat(utf8("Caldera Derived Key"), new Uint8Array([1]));

export interface PasswordClaim {
  secretBlock: string;
  timestamp: string;
  signature: string;
}

export class SrpClient {
  private readonly a: bigint;
  private readonly bigA: bigint;
  private readonly poolName: string;

  private constructor(a: bigint, bigA: bigint, poolName: string) {
    this.a = a;
    this.bigA = bigA;
    this.poolName = poolName;
  }

  static create(userPoolId: string, random: RandomSource): SrpClient {
    const bytes = new Uint8Array(PRIVATE_KEY_BYTES);
    random.fill(bytes);
    return SrpClient.withPrivateKey(userPoolId, bytes);
  }

  static withPrivateKey(userPoolId: string, privateKey: Uint8Array): SrpClient {
    return SrpClient.withGroup(poolName(userPoolId), privateKey);
  }

  static forDeviceGroup(groupKey: string, random: RandomSource): SrpClient {
    const bytes = new Uint8Array(PRIVATE_KEY_BYTES);
    random.fill(bytes);
    return SrpClient.withGroup(groupKey, bytes);
  }

  private static withGroup(name: string, privateKey: Uint8Array): SrpClient {
    const a = bigOf(privateKey);
    const bigA = modPow(G, a, N);
    // An all-zero key gives A = 1, which RFC 5054 rejects like A = 0.
    if (bigA <= 1n) throw new AmplifyError(AUTH_CODES.invalidArgument, "the SRP private key is degenerate");
    return new SrpClient(a, bigA, name);
  }

  /** `SRP_A` as Cognito takes it: unpadded lowercase hex. */
  srpA(): string {
    return this.bigA.toString(16);
  }

  passwordClaim(
    userIdForSrp: string,
    password: string,
    saltHex: string,
    srpBHex: string,
    secretBlock: string,
    unixMs: number,
  ): PasswordClaim {
    const bigB = parseHex(srpBHex, "SRP_B");
    if (bigB % N === 0n) throw badReply("SRP_B is a multiple of N");
    const salt = parseHex(saltHex, "SALT");
    const u = hashPadded(this.bigA, bigB);
    if (u === 0n) throw badReply("the SRP scrambler is zero");
    const identity = toHex(sha256(utf8(`${this.poolName}${userIdForSrp}:${password}`)));
    const x = hashHex(padHex(salt) + identity);
    const k = hashPadded(N, G);
    const kv = (k * modPow(G, x, N)) % N;
    const base = ((bigB % N) + N - kv) % N;
    const s = modPow(base, this.a + u * x, N);
    const key = hkdf(bytesOf(s), bytesOf(u));
    const block = base64Decode(secretBlock);
    if (block === null) throw badReply("SECRET_BLOCK is not base64");
    const timestamp = cognitoTimestamp(unixMs);
    const message = concat(utf8(this.poolName), utf8(userIdForSrp), block, utf8(timestamp));
    return { secretBlock, timestamp, signature: base64Encode(hmacSha256(key, message)) };
  }
}

export function deviceVerifier(
  groupKey: string,
  deviceKey: string,
  password: string,
  salt: Uint8Array,
): { verifier: string; salt: string } {
  const saltValue = bigOf(salt);
  const identity = toHex(sha256(utf8(`${groupKey}${deviceKey}:${password}`)));
  const x = hashHex(padHex(saltValue) + identity);
  return { verifier: base64Encode(bytesOf(modPow(G, x, N))), salt: base64Encode(bytesOf(saltValue)) };
}

/** The pool name is the part of the pool id after `_` (`us-east-1_AbC` -> `AbC`). */
export function poolName(userPoolId: string): string {
  const at = userPoolId.indexOf("_");
  const name = at < 0 ? "" : userPoolId.slice(at + 1);
  if (name === "") throw new AmplifyError(AUTH_CODES.invalidArgument, "the user pool id has no `_`");
  return name;
}

/** `Tue Mar 5 01:02:03 UTC 2024`: Cognito wants the day of month unpadded. */
export function cognitoTimestamp(unixMs: number): string {
  const DAYS = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const secs = Math.floor(unixMs / 1000);
  const days = Math.floor(secs / 86400);
  const rem = secs - days * 86400;
  const [year, month, day] = civilFromDays(days);
  const pad = (n: number) => String(n).padStart(2, "0");
  const weekday = DAYS[((days % 7) + 7) % 7];
  return `${weekday} ${MONTHS[month - 1]} ${day} ${pad(Math.floor(rem / 3600))}:${pad(Math.floor((rem % 3600) / 60))}:${pad(rem % 60)} UTC ${year}`;
}

/** Even-length hex with a leading `00` when the top bit is set, so it never reads as negative. */
export function padHex(value: bigint): string {
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  return /^[89a-f]/.test(hex) ? `00${hex}` : hex;
}

export function hashPadded(...values: bigint[]): bigint {
  return hashHex(values.map(padHex).join(""));
}

export function hashHex(hex: string): bigint {
  return bigOf(sha256(fromHex(hex) as Uint8Array));
}

export function bytesOf(value: bigint): Uint8Array {
  return fromHex(padHex(value)) as Uint8Array;
}

export function hkdf(ikm: Uint8Array, salt: Uint8Array): Uint8Array {
  const prk = hmacSha256(salt, ikm);
  return hmacSha256(prk, HKDF_INFO).slice(0, 16);
}

function bigOf(bytes: Uint8Array): bigint {
  return bytes.length === 0 ? 0n : BigInt(`0x${toHex(bytes)}`);
}

export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

function parseHex(text: string, what: string): bigint {
  if (!/^[0-9a-fA-F]+$/.test(text)) throw badReply(`${what} is not hex`);
  return BigInt(`0x${text}`);
}

function badReply(message: string): AmplifyError {
  return new AmplifyError(AUTH_CODES.invalidResponse, message);
}
