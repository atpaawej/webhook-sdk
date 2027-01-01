/**
 * Nominal branding helper (Total TypeScript pattern).
 * Prevents accidentally mixing structurally identical primitives
 * like webhook secrets, webhook IDs, and raw signatures.
 */
declare const __brand: unique symbol;

export type Brand<T, TBrand extends string> = T & {
  readonly [__brand]: TBrand;
};

/**
 * Flattens complex intersection types for cleaner IDE hovers.
 */
export type Prettify<T> = {
  [K in keyof T]: T[K];
} & {};

/**
 * Nominal branded primitives used across the SDK.
 */
export type WebhookSecret = Brand<string, "WebhookSecret">;
export type WebhookId = Brand<string, "WebhookId">;
export type WebhookSignature = Brand<string, "WebhookSignature">;
export type RawBody = Brand<string, "RawBody">;

/** Brand constructor helpers. */
export const asWebhookSecret = (value: string): WebhookSecret =>
  value as WebhookSecret;
export const asWebhookId = (value: string): WebhookId => value as WebhookId;
export const asWebhookSignature = (value: string): WebhookSignature =>
  value as WebhookSignature;
export const asRawBody = (value: string): RawBody => value as RawBody;

/**
 * Discriminated union result type for explicit, exception-free verification flows.
 */
export type Result<T, E> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };

export const ok = <T>(value: T): Result<T, never> => ({ ok: true, value });
export const err = <E>(error: E): Result<never, E> => ({ ok: false, error });

/**
 * Standard Schema v1 structural interface (zero runtime dependency).
 * Automatically supports Zod v3.24+/v4, Valibot, ArkType, and any conforming schema.
 * @see https://github.com/standard-schema/standard-schema
 */
export interface StandardSchemaV1<TInput = unknown, TOutput = TInput> {
  readonly "~standard": StandardSchemaV1Props<TInput, TOutput>;
}

export interface StandardSchemaV1Props<TInput = unknown, TOutput = TInput> {
  readonly version: 1;
  readonly vendor: string;
  readonly validate: (
    value: unknown,
  ) =>
    | StandardSchemaV1Result<TOutput>
    | Promise<StandardSchemaV1Result<TOutput>>;
  readonly types?: {
    readonly input: TInput;
    readonly output: TOutput;
  };
}

export type StandardSchemaV1Result<TOutput> =
  | { readonly value: TOutput; readonly issues?: undefined }
  | { readonly issues: readonly StandardSchemaV1Issue[] };

export interface StandardSchemaV1Issue {
  readonly message: string;
  readonly path?: readonly (PropertyKey | { readonly key: PropertyKey })[];
}

export type InferSchemaOutput<T> = T extends StandardSchemaV1<unknown, infer O>
  ? O
  : never;

export type EventSchemaMap = Record<string, StandardSchemaV1>;

/**
 * A single webhook secret or an ordered list for zero-downtime secret rotation.
 */
export type SecretInput = string | readonly string[];

/**
 * Result produced by a provider's `verify` method.
 */
export interface VerifiedWebhook<
  TEventName extends string = string,
  TData = unknown,
> {
  /** Provider-local event name (e.g. `"invoice.paid"` or `"push"`). */
  readonly event: TEventName;
  /** Unique delivery / event ID if supplied by the provider. */
  readonly id: WebhookId | undefined;
  /** Parsed (and optionally schema-validated) payload. */
  readonly data: TData;
  /** Unix timestamp in seconds when the event was signed, if supplied. */
  readonly timestamp: number | undefined;
  /** Exact raw body string verified against the signature. */
  readonly rawBody: RawBody;
  /** Original request headers. */
  readonly headers: Headers;
}

/**
 * Error detail returned in a failed verification `Result`.
 */
export interface VerificationFailure {
  readonly code:
    | "MISSING_SIGNATURE"
    | "INVALID_SIGNATURE"
    | "TIMESTAMP_EXPIRED"
    | "TIMESTAMP_INVALID"
    | "INVALID_PAYLOAD"
    | "SCHEMA_VALIDATION_FAILED"
    | "MISSING_HEADER"
    | "PROVIDER_NOT_FOUND";
  readonly message: string;
  readonly cause?: unknown;
}

/**
 * Minimal provider contract. Implement this to add any webhook provider.
 *
 * `TEvents` maps provider-local event names to their typed payload shapes.
 */
export interface WebhookProvider<
  TEvents extends Record<string, unknown> = Record<string, unknown>,
> {
  /** Default provider name used for diagnostics. */
  readonly name: string;
  /** Optional phantom type carrying the event payload map. */
  readonly __events?: TEvents;
  /**
   * Verifies the incoming request's raw body & headers and returns
   * a discriminated union `Result`.
   */
  verify(input: {
    readonly rawBody: string;
    readonly headers: Headers;
    readonly now?: number;
  }): Promise<Result<VerifiedWebhook<keyof TEvents & string, TEvents[keyof TEvents & string]>, VerificationFailure>>;
  /**
   * Optionally signs a payload so `webhooks.mock()` and `testing` helpers
   * can generate validly signed `Request` objects for this provider.
   */
  sign?(input: {
    readonly event: string;
    readonly payload: unknown;
    readonly id?: string;
    readonly timestamp?: number;
  }): Promise<{ readonly body: string; readonly headers: Record<string, string> }>;
}

export type AnyWebhookProvider = WebhookProvider<any>;

/** Extract the event payload map from a provider type. */
export type ProviderEvents<TProvider> = TProvider extends WebhookProvider<
  infer TEvents
>
  ? TEvents
  : Record<string, unknown>;

/**
 * Template-literal event key union: `"providerName:eventName"`.
 * Automatically inferred with `const` type parameters in `createWebhook`.
 */
export type EventKey<TProviders extends Record<string, AnyWebhookProvider>> = {
  [P in keyof TProviders & string]: `${P}:${keyof ProviderEvents<TProviders[P]> & string}`;
}[keyof TProviders & string];

/** Extract the provider name from `"provider:event"`. */
export type ExtractProvider<TKey extends string> =
  TKey extends `${infer P}:${string}` ? P : never;

/** Extract the local event name from `"provider:event"`. */
export type ExtractEvent<TKey extends string> =
  TKey extends `${string}:${infer E}` ? E : never;

/** Resolve the exact payload type for a given `"provider:event"` key. */
export type EventData<
  TProviders extends Record<string, AnyWebhookProvider>,
  TKey extends EventKey<TProviders>,
> = TKey extends `${infer P}:${infer E}`
  ? P extends keyof TProviders
    ? E extends keyof ProviderEvents<TProviders[P]>
      ? ProviderEvents<TProviders[P]>[E]
      : unknown
    : unknown
  : unknown;

/**
 * Strongly typed event delivered to handlers registered via `.on()`.
 */
export interface WebhookEvent<
  TProvider extends string = string,
  TEvent extends string = string,
  TData = unknown,
> {
  /** Provider key registered in `createWebhook({ providers })`. */
  readonly provider: TProvider;
  /** Provider-local event name (e.g. `"invoice.paid"`). */
  readonly event: TEvent;
  /** Full namespaced key (e.g. `"stripe:invoice.paid"`). */
  readonly key: `${TProvider}:${TEvent}`;
  /** Delivery ID when present. */
  readonly id: WebhookId | undefined;
  /** Strongly typed event payload. */
  readonly data: TData;
  /** Unix timestamp (seconds) when the webhook was signed. */
  readonly timestamp: number | undefined;
  /** Exact raw body string verified against the signature. */
  readonly rawBody: RawBody;
  /** Request headers. */
  readonly headers: Headers;
  /** Original Fetch `Request`. */
  readonly request: Request;
}

export type WebhookHandler<
  TProvider extends string = string,
  TEvent extends string = string,
  TData = unknown,
> = (
  event: Prettify<WebhookEvent<TProvider, TEvent, TData>>,
) => void | Response | Promise<void | Response>;

/**
 * Pluggable idempotency store to prevent double-processing retried deliveries.
 */
export interface IdempotencyStore {
  has(key: string): boolean | Promise<boolean>;
  set(key: string, ttlSeconds?: number): void | Promise<void>;
}

export interface WebhookHooks {
  /** Called before provider verification begins. */
  readonly beforeVerify?: (context: {
    readonly provider: string;
    readonly request: Request;
  }) => void | Promise<void>;
  /** Called after a handler finishes successfully. */
  readonly afterEvent?: (context: {
    readonly event: WebhookEvent<string, string, unknown>;
    readonly durationMs: number;
  }) => void | Promise<void>;
  /** Called when a verified event has no registered handler. */
  readonly onUnhandled?: (
    event: WebhookEvent<string, string, unknown>,
  ) => void | Response | Promise<void | Response>;
  /** Called when verification or a handler throws/fails. */
  readonly onError?: (
    error: unknown,
    context: {
      readonly provider: string | undefined;
      readonly request: Request;
    },
  ) => void | Response | Promise<void | Response>;
}

/**
 * Normalizes a single secret or array of secrets into a non-empty array.
 */
export function normalizeSecrets(secret: SecretInput): readonly string[] {
  const list = Array.isArray(secret) ? secret : [secret];
  const filtered = list.filter((s): s is string => typeof s === "string" && s.length > 0);
  if (filtered.length === 0) {
    throw new Error("Webhook secret must be a non-empty string or array of non-empty strings.");
  }
  return filtered;
}
