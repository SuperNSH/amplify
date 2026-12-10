// The nsh runtime's global crypto has node's createHash/createHmac; bun's does not.
import { createHash, createHmac } from "node:crypto";

Object.assign(globalThis.crypto, { createHash, createHmac });
