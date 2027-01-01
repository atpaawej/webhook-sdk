import { hmacBase64, verifyAnySecret } from "../crypto.js";
import {
  asRawBody,
  asWebhookId,
  err,
  normalizeSecrets,
  ok,
  type SecretInput,
  type WebhookProvider,
} from "../types.js";

export interface ShopifyWebhookOptions {
  /** Shopify webhook signing secret, or array for zero-downtime rotation. */
  readonly secret: SecretInput;
  /** Provider name used in diagnostics. Defaults to `"shopify"`. */
  readonly name?: string;
}

/**
 * Shopify webhook provider (`x-shopify-hmac-sha256` Base64 HMAC-SHA256,
 * event name from `x-shopify-topic`, delivery ID from `x-shopify-webhook-id`).
 * Supports secret rotation.
 */
export function shopify<
  TEvents extends Record<string, unknown> = Record<string, unknown>,
>(options: ShopifyWebhookOptions): WebhookProvider<TEvents> {
  const secrets = normalizeSecrets(options.secret);
  const name = options.name ?? "shopify";

  type TKey = keyof TEvents & string;
  type TVal = TEvents[TKey];

  return {
    name,
    async verify({ rawBody, headers }) {
      const signatureHeader = headers.get("x-shopify-hmac-sha256")?.trim();
      if (!signatureHeader) {
        return err({
          code: "MISSING_SIGNATURE",
          message: "Missing required 'x-shopify-hmac-sha256' header.",
        });
      }

      const topic = headers.get("x-shopify-topic")?.trim();
      if (!topic) {
        return err({
          code: "MISSING_HEADER",
          message: "Missing required 'x-shopify-topic' header.",
        });
      }

      const valid = await verifyAnySecret(
        secrets,
        (secret) => hmacBase64(secret, rawBody),
        [signatureHeader],
      );

      if (!valid) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid Shopify webhook signature.",
        });
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody);
      } catch (cause) {
        return err({
          code: "INVALID_PAYLOAD",
          message: "Webhook body is not valid JSON.",
          cause,
        });
      }

      const webhookId = headers.get("x-shopify-webhook-id")?.trim();

      return ok({
        event: topic as TKey,
        id: webhookId ? asWebhookId(webhookId) : undefined,
        data: parsed as TVal,
        timestamp: undefined,
        rawBody: asRawBody(rawBody),
        headers,
      });
    },

    async sign({ event, payload, id }) {
      const body = typeof payload === "string" ? payload : JSON.stringify(payload);
      const webhookId = id ?? crypto.randomUUID();
      const signature = await hmacBase64(secrets[0]!, body);
      return {
        body,
        headers: {
          "content-type": "application/json",
          "x-shopify-topic": event,
          "x-shopify-webhook-id": webhookId,
          "x-shopify-hmac-sha256": signature,
        },
      };
    },
  };
}
