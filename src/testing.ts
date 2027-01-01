import { WebhookConfigError } from "./errors.js";
import type {
  AnyWebhookProvider,
  EventData,
  EventKey,
  ProviderEvents,
} from "./types.js";
import { createWebhook } from "./webhook.js";
import type {
  CreateWebhookOptions,
  MockRequestOptions,
  WebhookInstance,
} from "./webhook.js";

export interface SignedRequestOptions {
  /** URL for the generated `Request`. Default: `https://example.com/webhooks/<provider>`. */
  readonly url?: string;
  /** Explicit delivery ID passed to `provider.sign()`. */
  readonly id?: string;
  /** Explicit Unix timestamp (seconds) passed to `provider.sign()`. */
  readonly timestamp?: number;
  /** Additional headers merged into the generated `Request`. */
  readonly headers?: Record<string, string>;
}

/**
 * Generates a genuinely signed Fetch `Request` for any provider that implements `sign()`.
 * Useful for unit and integration testing without webhooks tunnels.
 */
export async function createSignedRequest<
  TProvider extends AnyWebhookProvider,
  TEvent extends keyof ProviderEvents<TProvider> & string = keyof ProviderEvents<TProvider> & string,
>(
  provider: TProvider,
  event: TEvent,
  payload: ProviderEvents<TProvider>[TEvent],
  options?: SignedRequestOptions,
): Promise<Request> {
  if (typeof provider.sign !== "function") {
    throw new WebhookConfigError(
      `Provider "${provider.name}" does not implement sign(), so createSignedRequest() cannot sign requests for it.`,
    );
  }

  const signInput = {
    event,
    payload,
    ...(options?.id !== undefined ? { id: options.id } : {}),
    ...(options?.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
  };

  const signed = await provider.sign(signInput);
  const headers = new Headers(signed.headers);
  if (!headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  if (options?.headers !== undefined) {
    for (const [k, v] of Object.entries(options.headers)) {
      headers.set(k, v);
    }
  }

  const url = options?.url ?? `https://example.com/webhooks/${provider.name}`;
  return new Request(url, {
    method: "POST",
    headers,
    body: signed.body,
  });
}

export interface TestWebhookInstance<
  TProviders extends Record<string, AnyWebhookProvider>,
> extends WebhookInstance<TProviders> {
  /**
   * Builds a validly signed `Request` via `mock()` and dispatches it through `handle()`.
   */
  send<TKey extends EventKey<TProviders>>(
    key: TKey,
    payload: EventData<TProviders, TKey>,
    options?: MockRequestOptions,
  ): Promise<{ readonly request: Request; readonly response: Response }>;
}

/**
 * Creates a webhook instance augmented with a `.send(key, payload, options?)` helper
 * for end-to-end handler testing without tunnels or HTTP servers.
 */
export function createTestWebhook<
  const TProviders extends Record<string, AnyWebhookProvider>,
>(options: CreateWebhookOptions<TProviders>): TestWebhookInstance<TProviders> {
  const webhook = createWebhook(options);

  return {
    providers: webhook.providers,

    on(key: string, handler: (...args: any[]) => any) {
      webhook.on(key as any, handler);
      return this;
    },

    verify(request, verifyOptions) {
      return webhook.verify(request, verifyOptions);
    },

    handle(request, handleOptions) {
      return webhook.handle(request, handleOptions);
    },

    handler(handlerOptions) {
      return webhook.handler(handlerOptions);
    },

    mock(key, payload, mockOptions) {
      return webhook.mock(key, payload, mockOptions);
    },

    async send(key, payload, mockOptions) {
      const request = await webhook.mock(key, payload, mockOptions);
      const response = await webhook.handle(request);
      return { request, response };
    },
  };
}
