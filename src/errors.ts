import type { VerificationFailure } from "./types.js";

export type WebhookErrorCode =
  | VerificationFailure["code"]
  | "CONFIG_ERROR"
  | "RETRYABLE_ERROR"
  | "NON_RETRYABLE_ERROR";

/**
 * Base error class for all errors emitted by `@atpaawej/webhook-sdk`.
 */
export class WebhookError extends Error {
  readonly code: WebhookErrorCode;
  readonly status: number;

  constructor(
    code: WebhookErrorCode,
    message: string,
    options?: { readonly status?: number; readonly cause?: unknown },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "WebhookError";
    this.code = code;
    this.status = options?.status ?? 400;
  }
}

export class WebhookVerificationError extends WebhookError {
  constructor(failure: VerificationFailure) {
    super(failure.code, failure.message, {
      status: failure.code === "PROVIDER_NOT_FOUND" ? 404 : 400,
      cause: failure.cause,
    });
    this.name = "WebhookVerificationError";
  }
}

export class WebhookConfigError extends WebhookError {
  constructor(message: string) {
    super("CONFIG_ERROR", message, { status: 500 });
    this.name = "WebhookConfigError";
  }
}

/**
 * Throw inside a handler to signal a transient failure (maps to HTTP 500 by default)
 * so the webhook provider retries delivery.
 */
export class RetryableError extends WebhookError {
  constructor(message: string, options?: { readonly status?: number; readonly cause?: unknown }) {
    super("RETRYABLE_ERROR", message, {
      status: options?.status ?? 500,
      cause: options?.cause,
    });
    this.name = "RetryableError";
  }
}

/**
 * Throw inside a handler to signal a permanent failure (maps to HTTP 400/2xx
 * depending on configuration) so the provider does not needlessly retry.
 */
export class NonRetryableError extends WebhookError {
  constructor(message: string, options?: { readonly status?: number; readonly cause?: unknown }) {
    super("NON_RETRYABLE_ERROR", message, {
      status: options?.status ?? 400,
      cause: options?.cause,
    });
    this.name = "NonRetryableError";
  }
}

/**
 * Exhaustiveness check helper (Total TypeScript pattern).
 */
export function assertNever(value: never, message = "Unexpected value"): never {
  throw new Error(`${message}: ${String(value)}`);
}
