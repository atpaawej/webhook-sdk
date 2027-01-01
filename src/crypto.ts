const encoder = new TextEncoder();

export type HmacAlgorithm = "SHA-256" | "SHA-512";

/** Encode a byte array to lowercase hexadecimal. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

/** Encode a byte array to standard Base64 (runtime-agnostic). */
export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

/** Decode a Base64 string into a Uint8Array (runtime-agnostic). */
export function base64ToBytes(base64: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(base64, "base64"));
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Constant-time string/byte comparison to mitigate timing attacks.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const bytesA = encoder.encode(a);
  const bytesB = encoder.encode(b);
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Compute an HMAC digest using Web Crypto (`crypto.subtle`).
 * Works identically across Node 20+, Bun, Deno, Cloudflare Workers, and Vercel Edge.
 */
export async function computeHmacBytes(
  secret: string | Uint8Array,
  payload: string,
  algorithm: HmacAlgorithm = "SHA-256",
): Promise<Uint8Array> {
  const rawKey = typeof secret === "string" ? encoder.encode(secret) : secret;
  const keyBuffer = new ArrayBuffer(rawKey.byteLength);
  new Uint8Array(keyBuffer).set(rawKey);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBuffer,
    { name: "HMAC", hash: algorithm },
    false,
    ["sign"],
  );
  const data = encoder.encode(payload);
  const dataBuffer = new ArrayBuffer(data.byteLength);
  new Uint8Array(dataBuffer).set(data);
  const signature = await crypto.subtle.sign("HMAC", cryptoKey, dataBuffer);
  return new Uint8Array(signature);
}

/** Compute an HMAC digest encoded as lowercase hex. */
export async function hmacHex(
  secret: string | Uint8Array,
  payload: string,
  algorithm: HmacAlgorithm = "SHA-256",
): Promise<string> {
  return bytesToHex(await computeHmacBytes(secret, payload, algorithm));
}

/** Compute an HMAC digest encoded as standard Base64. */
export async function hmacBase64(
  secret: string | Uint8Array,
  payload: string,
  algorithm: HmacAlgorithm = "SHA-256",
): Promise<string> {
  return bytesToBase64(await computeHmacBytes(secret, payload, algorithm));
}

/**
 * Checks whether a candidate signature matches any expected secret's computed HMAC.
 * Supports zero-downtime secret rotation out of the box.
 */
export async function verifyAnySecret(
  secrets: readonly string[],
  computeExpected: (secret: string) => Promise<string>,
  candidates: readonly string[],
): Promise<boolean> {
  let matched = false;
  for (const secret of secrets) {
    const expected = await computeExpected(secret);
    for (const candidate of candidates) {
      if (timingSafeEqual(expected, candidate)) {
        matched = true;
      }
    }
  }
  return matched;
}

/**
 * Validate a Unix timestamp (seconds) against a tolerance window.
 * Default tolerance is 300 seconds (5 minutes).
 */
export function isTimestampWithinTolerance(
  timestampSeconds: number,
  toleranceSeconds: number,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): boolean {
  if (!Number.isFinite(timestampSeconds)) return false;
  if (toleranceSeconds <= 0) return true;
  return Math.abs(nowSeconds - timestampSeconds) <= toleranceSeconds;
}
