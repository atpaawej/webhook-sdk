import {
  NonRetryableError,
  RetryableError,
  WebhookConfigError,
  WebhookError,
  WebhookVerificationError,
} from "./errors.js";
import { err, ok } from "./types.js";
import type {
  AnyWebhookProvider,
  EventData,
  EventKey,
  ExtractEvent,
  ExtractProvider,
  IdempotencyStore,
  ProviderEvents,
  Result,
  VerificationFailure,
  WebhookEvent,
  WebhookHandler,
  WebhookHooks,
} from "./types.js";

export interface CreateWebhookOptions<
  TProviders extends Record<string, AnyWebhookProvider>,
> {
  /** Map of provider keys to provider instances. */
  readonly providers: TProviders;
  /** Optional idempotency store to prevent duplicate event processing. */
  readonly idempotency?: IdempotencyStore;
  /** Optional default TTL in seconds passed to `idempotency.set()`. */
  readonly idempotencyTtlSeconds?: number;
  /** Optional lifecycle hooks. */
  readonly hooks?: WebhookHooks;
}

export interface VerifyOptions<
  TProviders extends Record<string, AnyWebhookProvider>,
> {
  /** Explicitly select a registered provider key instead of inferring from URL or single-provider default. */
  readonly provider?: keyof TProviders & string;
  /** Override current Unix timestamp in seconds (useful for deterministic testing). */
  readonly now?: number;
}

export interface HandleOptions<
  TProviders extends Record<string, AnyWebhookProvider>,
> extends VerifyOptions<TProviders> {
  /** Override idempotency TTL in seconds for requests handled by this call. */
  readonly idempotencyTtlSeconds?: number;
}

export interface MockRequestOptions {
  /** URL for the generated `Request`. Default: `https://example.com/webhooks/<provider>`. */
  readonly url?: string;
  /** Explicit delivery ID passed to the provider's `sign()` method. */
  readonly id?: string;
  /** Explicit Unix timestamp (seconds) passed to the provider's `sign()` method. */
  readonly timestamp?: number;
  /** Additional headers merged into the generated `Request`. */
  readonly headers?: Record<string, string>;
}

export type AnyWebhookEvent<
  TProviders extends Record<string, AnyWebhookProvider>,
> = WebhookEvent<keyof TProviders & string, string, unknown>;

export interface WebhookInstance<
  TProviders extends Record<string, AnyWebhookProvider>,
> {
  readonly providers: TProviders;

  on<TKey extends EventKey<TProviders>>(
    key: TKey,
    handler: WebhookHandler<
      ExtractProvider<TKey>,
      ExtractEvent<TKey>,
      EventData<TProviders, TKey>
    >,
  ): this;
  on<TProvider extends keyof TProviders & string>(
    key: `${TProvider}:*`,
    handler: WebhookHandler<
      TProvider,
      keyof ProviderEvents<TProviders[TProvider]> & string,
      ProviderEvents<TProviders[TProvider]>[keyof ProviderEvents<TProviders[TProvider]> & string]
    >,
  ): this;
  on(
    key: "*",
    handler: WebhookHandler<keyof TProviders & string, string, unknown>,
  ): this;

  verify(
    request: Request,
    options?: VerifyOptions<TProviders>,
  ): Promise<Result<AnyWebhookEvent<TProviders>, VerificationFailure>>;

  handle(
    request: Request,
    options?: HandleOptions<TProviders>,
  ): Promise<Response>;

  handler(
    options?: HandleOptions<TProviders>,
  ): (request: Request) => Promise<Response>;

  mock<TKey extends EventKey<TProviders>>(
    key: TKey,
    payload: EventData<TProviders, TKey>,
    options?: MockRequestOptions,
  ): Promise<Request>;
}

type ErasedHandler = (
  event: WebhookEvent<string, string, unknown>,
) => void | Response | Promise<void | Response>;

function jsonResponse(body: Record<string, unknown>, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function getLastPathSegment(urlString: string): string | undefined {
  let pathname: string;
  try {
    pathname = new URL(urlString).pathname;
  } catch {
    const queryIndex = urlString.indexOf("?");
    pathname = queryIndex === -1 ? urlString : urlString.slice(0, queryIndex);
  }
  const segments = pathname.split("/").filter((s) => s.length > 0);
  return segments.at(-1);
}

/**
 * Creates a strongly typed webhook router with Web Standards `Request`/`Response` handling.
 */
export function createWebhook<
  const TProviders extends Record<string, AnyWebhookProvider>,
>(options: CreateWebhookOptions<TProviders>): WebhookInstance<TProviders> {
  const { providers, idempotency, idempotencyTtlSeconds, hooks } = options;
  const providerNames = Object.keys(providers) as (keyof TProviders & string)[];
  const handlers = new Map<string, ErasedHandler[]>();

  const resolveProvider = (
    request: Request,
    explicitProvider: string | undefined,
  ): Result<
    { readonly name: keyof TProviders & string; readonly provider: AnyWebhookProvider },
    VerificationFailure
  > => {
    if (explicitProvider !== undefined) {
      const provider = providers[explicitProvider];
      if (provider === undefined) {
        return err({
          code: "PROVIDER_NOT_FOUND",
          message: `Unknown webhook provider "${explicitProvider}".`,
        });
      }
      return ok({ name: explicitProvider as keyof TProviders & string, provider });
    }

    const lastSegment = getLastPathSegment(request.url);
    if (lastSegment !== undefined && Object.hasOwn(providers, lastSegment)) {
      const provider = providers[lastSegment];
      if (provider !== undefined) {
        return ok({ name: lastSegment as keyof TProviders & string, provider });
      }
    }

    if (providerNames.length === 1) {
      const singleName = providerNames[0]!;
      const provider = providers[singleName];
      if (provider !== undefined) {
        return ok({ name: singleName, provider });
      }
    }

    return err({
      code: "PROVIDER_NOT_FOUND",
      message:
        providerNames.length === 0
          ? "No webhook providers are registered."
          : `Could not resolve webhook provider from request URL "${request.url}". Specify options.provider or include the provider name as the last path segment.`,
    });
  };

  const verifyWithResolved = async (
    request: Request,
    providerName: keyof TProviders & string,
    provider: AnyWebhookProvider,
    now: number | undefined,
  ): Promise<Result<AnyWebhookEvent<TProviders>, VerificationFailure>> => {
    const rawBody = await request.text();
    const verifyInput =
      now !== undefined
        ? { rawBody, headers: request.headers, now }
        : { rawBody, headers: request.headers };

    const result = await provider.verify(verifyInput);
    if (!result.ok) return result;

    const verified = result.value;
    return ok({
      provider: providerName,
      event: verified.event,
      key: `${providerName}:${verified.event}`,
      id: verified.id,
      data: verified.data,
      timestamp: verified.timestamp,
      rawBody: verified.rawBody,
      headers: verified.headers,
      request,
    });
  };

  const errorToResponse = async (
    error: unknown,
    providerName: string | undefined,
    request: Request,
  ): Promise<Response> => {
    const hookResponse = await hooks?.onError?.(error, {
      provider: providerName,
      request,
    });
    if (hookResponse instanceof Response) {
      return hookResponse;
    }

    if (
      error instanceof RetryableError ||
      error instanceof NonRetryableError ||
      error instanceof WebhookVerificationError ||
      error instanceof WebhookError
    ) {
      return jsonResponse({ error: error.message, code: error.code }, error.status);
    }

    const message =
      error instanceof Error ? error.message : "Internal webhook error";
    return jsonResponse({ error: message, code: "RETRYABLE_ERROR" }, 500);
  };

  const getMatchingHandlers = (
    providerName: string,
    eventKey: string,
  ): readonly ErasedHandler[] => {
    const exact = handlers.get(eventKey);
    if (exact !== undefined && exact.length > 0) return exact;

    const providerWildcard = handlers.get(`${providerName}:*`);
    if (providerWildcard !== undefined && providerWildcard.length > 0) {
      return providerWildcard;
    }

    const globalWildcard = handlers.get("*");
    if (globalWildcard !== undefined && globalWildcard.length > 0) {
      return globalWildcard;
    }

    return [];
  };

  const handle = async (
    request: Request,
    handleOptions?: HandleOptions<TProviders>,
  ): Promise<Response> => {
    const resolved = resolveProvider(request, handleOptions?.provider);
    if (!resolved.ok) {
      return errorToResponse(
        new WebhookVerificationError(resolved.error),
        undefined,
        request,
      );
    }

    const { name: providerName, provider } = resolved.value;

    try {
      await hooks?.beforeVerify?.({ provider: providerName, request });

      const result = await verifyWithResolved(
        request,
        providerName,
        provider,
        handleOptions?.now,
      );
      if (!result.ok) {
        return await errorToResponse(
          new WebhookVerificationError(result.error),
          providerName,
          request,
        );
      }

      const event = result.value;
      const idempotencyKey =
        event.id !== undefined ? `${event.provider}:${event.id}` : undefined;

      if (idempotency !== undefined && idempotencyKey !== undefined) {
        const alreadySeen = await idempotency.has(idempotencyKey);
        if (alreadySeen) {
          return jsonResponse({ received: true, duplicate: true }, 200);
        }
      }

      const matchedHandlers = getMatchingHandlers(event.provider, event.key);
      const ttl = handleOptions?.idempotencyTtlSeconds ?? idempotencyTtlSeconds;

      if (matchedHandlers.length === 0) {
        const unhandledResponse = await hooks?.onUnhandled?.(event);
        if (idempotency !== undefined && idempotencyKey !== undefined) {
          await idempotency.set(idempotencyKey, ttl);
        }
        if (unhandledResponse instanceof Response) {
          return unhandledResponse;
        }
        return jsonResponse({ received: true, unhandled: true }, 200);
      }

      const startMs = performance.now();
      let response: Response | undefined;
      for (const fn of matchedHandlers) {
        const resultResponse = await fn(event);
        if (resultResponse instanceof Response) {
          response = resultResponse;
        }
      }
      const durationMs = performance.now() - startMs;

      await hooks?.afterEvent?.({ event, durationMs });

      if (idempotency !== undefined && idempotencyKey !== undefined) {
        await idempotency.set(idempotencyKey, ttl);
      }

      return response ?? jsonResponse({ received: true }, 200);
    } catch (error) {
      return errorToResponse(error, providerName, request);
    }
  };

  const instance: WebhookInstance<TProviders> = {
    providers,

    on(key: string, handler: (...args: any[]) => any) {
      let list = handlers.get(key);
      if (list === undefined) {
        list = [];
        handlers.set(key, list);
      }
      list.push(handler as ErasedHandler);
      return this;
    },

    async verify(
      request: Request,
      verifyOptions?: VerifyOptions<TProviders>,
    ): Promise<Result<AnyWebhookEvent<TProviders>, VerificationFailure>> {
      const resolved = resolveProvider(request, verifyOptions?.provider);
      if (!resolved.ok) return resolved;
      return verifyWithResolved(
        request,
        resolved.value.name,
        resolved.value.provider,
        verifyOptions?.now,
      );
    },

    handle,

    handler(handlerOptions?: HandleOptions<TProviders>) {
      return (request: Request) => handle(request, handlerOptions);
    },

    async mock(key, payload, mockOptions) {
      const sepIndex = key.indexOf(":");
      if (sepIndex === -1) {
        throw new WebhookConfigError(
          `Invalid event key "${key}". Expected "provider:event".`,
        );
      }

      const providerName = key.slice(0, sepIndex);
      const eventName = key.slice(sepIndex + 1);
      const provider = providers[providerName];
      if (provider === undefined) {
        throw new WebhookConfigError(
          `Unknown webhook provider "${providerName}".`,
        );
      }
      if (typeof provider.sign !== "function") {
        throw new WebhookConfigError(
          `Provider "${providerName}" does not implement sign(), so mock() cannot sign requests for it.`,
        );
      }

      const signInput = {
        event: eventName,
        payload,
        ...(mockOptions?.id !== undefined ? { id: mockOptions.id } : {}),
        ...(mockOptions?.timestamp !== undefined
          ? { timestamp: mockOptions.timestamp }
          : {}),
      };

      const signed = await provider.sign(signInput);
      const headers = new Headers(signed.headers);
      if (!headers.has("content-type")) {
        headers.set("content-type", "application/json");
      }
      if (mockOptions?.headers !== undefined) {
        for (const [k, v] of Object.entries(mockOptions.headers)) {
          headers.set(k, v);
        }
      }

      const url =
        mockOptions?.url ?? `https://example.com/webhooks/${providerName}`;
      return new Request(url, {
        method: "POST",
        headers,
        body: signed.body,
      });
    },
  };

  return instance;
}
