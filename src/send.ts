import { base64ToBytes, hmacBase64 } from "./crypto.js";
import { asWebhookId, normalizeSecrets } from "./types.js";
import type { SecretInput, WebhookId } from "./types.js";

const WHSEC_PREFIX = "whsec_";

export interface SenderOptions {
  /** Single signing secret or ordered list of secrets for zero-downtime rotation. */
  readonly secret: SecretInput;
  /** Maximum number of retry attempts after the initial request. Default: 3. */
  readonly retries?: number;
  /** Base backoff delay in milliseconds between retries. Default: 500. */
  readonly retryDelayMs?: number;
  /** Maximum backoff delay in milliseconds. Default: 30,000. */
  readonly maxRetryDelayMs?: number;
  /** Apply jitter to retry delays. Default: true. */
  readonly jitter?: boolean;
  /** Request timeout in milliseconds using `AbortSignal.timeout`. Default: 10,000. */
  readonly timeoutMs?: number;
  /** Custom `fetch` implementation for testing or custom runtimes. */
  readonly fetch?: typeof globalThis.fetch;
  /** Default headers merged into every outbound webhook request. */
  readonly headers?: Record<string, string>;
}

export interface SendOptions {
  /** Explicit `webhook-id` header value. Auto-generated when omitted. */
  readonly id?: string;
  /** Explicit Unix timestamp in seconds for `webhook-timestamp`. */
  readonly timestamp?: number;
  /** Additional per-request headers. */
  readonly headers?: Record<string, string>;
  /** Override max retry attempts for this call. */
  readonly retries?: number;
  /** Override base retry delay (ms) for this call. */
  readonly retryDelayMs?: number;
  /** Override max retry delay (ms) for this call. */
  readonly maxRetryDelayMs?: number;
  /** Override jitter setting for this call. */
  readonly jitter?: boolean;
  /** Override timeout (ms) for this call. */
  readonly timeoutMs?: number;
  /** Optional abort signal combined with the request timeout. */
  readonly signal?: AbortSignal;
}

export interface SendResult {
  readonly ok: boolean;
  readonly status: number;
  readonly id: WebhookId;
  readonly attempts: number;
  readonly response?: Response;
  readonly error?: unknown;
}

export interface StandardWebhookSignature {
  readonly id: WebhookId;
  readonly timestamp: number;
  readonly signature: string;
  readonly headers: Record<string, string>;
}

export interface WebhookSender {
  send(
    url: string | URL,
    payload: unknown,
    options?: SendOptions,
  ): Promise<SendResult>;
}

function decodeStandardWebhookSecret(secret: string): Uint8Array | string {
  if (secret.startsWith(WHSEC_PREFIX)) {
    return base64ToBytes(secret.slice(WHSEC_PREFIX.length));
  }
  return secret;
}

/**
 * Computes Standard Webhooks signature headers (`webhook-id`, `webhook-timestamp`,
 * `webhook-signature`) for a raw payload body.
 */
export async function signStandardWebhook(input: {
  readonly secret: SecretInput;
  readonly body: string;
  readonly id?: string;
  readonly timestamp?: number;
}): Promise<StandardWebhookSignature> {
  const secrets = normalizeSecrets(input.secret);
  const id = input.id ?? `msg_${crypto.randomUUID()}`;
  const timestamp = input.timestamp ?? Math.floor(Date.now() / 1000);
  const signedPayload = `${id}.${timestamp}.${input.body}`;

  const signatures: string[] = [];
  for (const secret of secrets) {
    const key = decodeStandardWebhookSecret(secret);
    const digest = await hmacBase64(key, signedPayload, "SHA-256");
    signatures.push(`v1,${digest}`);
  }
  const signature = signatures.join(" ");

  return {
    id: asWebhookId(id),
    timestamp,
    signature,
    headers: {
      "webhook-id": id,
      "webhook-timestamp": String(timestamp),
      "webhook-signature": signature,
    },
  };
}

function computeRetryDelay(
  attempt: number,
  baseDelayMs: number,
  maxDelayMs: number,
  jitter: boolean,
): number {
  const exponential = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
  if (!jitter) return exponential;
  return Math.round(exponential * (0.5 + Math.random() * 0.5));
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function buildRequestSignal(
  timeoutMs: number,
  callerSignal: AbortSignal | undefined,
): AbortSignal | undefined {
  const hasTimeout = Number.isFinite(timeoutMs) && timeoutMs > 0;
  if (hasTimeout && callerSignal !== undefined) {
    return AbortSignal.any([callerSignal, AbortSignal.timeout(timeoutMs)]);
  }
  if (hasTimeout) {
    return AbortSignal.timeout(timeoutMs);
  }
  return callerSignal;
}

/**
 * Creates an outbound webhook sender signed per the Standard Webhooks specification,
 * with configurable exponential backoff retries, jitter, and timeouts.
 */
export function createSender(options: SenderOptions): WebhookSender {
  const secrets = normalizeSecrets(options.secret);
  const defaultRetries = options.retries ?? 3;
  const defaultRetryDelayMs = options.retryDelayMs ?? 500;
  const defaultMaxRetryDelayMs = options.maxRetryDelayMs ?? 30_000;
  const defaultJitter = options.jitter ?? true;
  const defaultTimeoutMs = options.timeoutMs ?? 10_000;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const defaultHeaders = options.headers;

  return {
    async send(
      url: string | URL,
      payload: unknown,
      sendOptions?: SendOptions,
    ): Promise<SendResult> {
      const body =
        typeof payload === "string" ? payload : JSON.stringify(payload);
      const retries = sendOptions?.retries ?? defaultRetries;
      const retryDelayMs = sendOptions?.retryDelayMs ?? defaultRetryDelayMs;
      const maxRetryDelayMs =
        sendOptions?.maxRetryDelayMs ?? defaultMaxRetryDelayMs;
      const jitter = sendOptions?.jitter ?? defaultJitter;
      const timeoutMs = sendOptions?.timeoutMs ?? defaultTimeoutMs;
      const maxAttempts = Math.max(1, retries + 1);

      const signInput = {
        secret: secrets,
        body,
        ...(sendOptions?.id !== undefined ? { id: sendOptions.id } : {}),
        ...(sendOptions?.timestamp !== undefined
          ? { timestamp: sendOptions.timestamp }
          : {}),
      };
      const signed = await signStandardWebhook(signInput);

      const headers = new Headers();
      headers.set("content-type", "application/json");
      if (defaultHeaders !== undefined) {
        for (const [k, v] of Object.entries(defaultHeaders)) {
          headers.set(k, v);
        }
      }
      if (sendOptions?.headers !== undefined) {
        for (const [k, v] of Object.entries(sendOptions.headers)) {
          headers.set(k, v);
        }
      }
      for (const [k, v] of Object.entries(signed.headers)) {
        headers.set(k, v);
      }

      let lastError: unknown;
      let lastResponse: Response | undefined;

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        const signal = buildRequestSignal(timeoutMs, sendOptions?.signal);
        try {
          const init: RequestInit = {
            method: "POST",
            headers,
            body,
            ...(signal !== undefined ? { signal } : {}),
          };
          const response = await fetchImpl(url, init);
          lastResponse = response;

          if (response.ok) {
            return {
              ok: true,
              status: response.status,
              id: signed.id,
              attempts: attempt,
              response,
            };
          }

          // Do not retry client errors (4xx).
          if (response.status >= 400 && response.status < 500) {
            return {
              ok: false,
              status: response.status,
              id: signed.id,
              attempts: attempt,
              response,
            };
          }

          // Server error (5xx) — retry if attempts remain.
          if (attempt < maxAttempts) {
            await sleep(
              computeRetryDelay(attempt, retryDelayMs, maxRetryDelayMs, jitter),
            );
            continue;
          }

          return {
            ok: false,
            status: response.status,
            id: signed.id,
            attempts: attempt,
            response,
          };
        } catch (error) {
          lastError = error;
          if (attempt < maxAttempts) {
            await sleep(
              computeRetryDelay(attempt, retryDelayMs, maxRetryDelayMs, jitter),
            );
            continue;
          }
        }
      }

      return {
        ok: false,
        status: lastResponse?.status ?? 0,
        id: signed.id,
        attempts: maxAttempts,
        ...(lastResponse !== undefined ? { response: lastResponse } : {}),
        ...(lastError !== undefined ? { error: lastError } : {}),
      };
    },
  };
}
