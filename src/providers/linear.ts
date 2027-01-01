import { hmacHex, verifyAnySecret } from "../crypto.js";
import {
  asRawBody,
  asWebhookId,
  err,
  normalizeSecrets,
  ok,
  type SecretInput,
  type WebhookProvider,
} from "../types.js";

export interface LinearWebhookOptions {
  /** Linear webhook signing secret, or array for zero-downtime rotation. */
  readonly secret: SecretInput;
  /** Provider name used in diagnostics. Defaults to `"linear"`. */
  readonly name?: string;
}

function extractLinearEventName(payload: unknown): string {
  if (typeof payload === "object" && payload !== null) {
    const record = payload as Record<string, unknown>;
    const type =
      typeof record.type === "string" && record.type.length > 0
        ? record.type
        : undefined;
    const action =
      typeof record.action === "string" && record.action.length > 0
        ? record.action
        : undefined;
    if (type && action) return `${type}.${action}`;
    if (type) return type;
  }
  return "unknown";
}

/**
 * Linear webhook provider (`linear-signature` hex HMAC-SHA256,
 * event name from `payload.type` + optional `payload.action`,
 * delivery ID from `linear-delivery` header or `payload.webhookId`).
 * Supports secret rotation.
 */
export function linear<
  TEvents extends Record<string, unknown> = Record<string, unknown>,
>(options: LinearWebhookOptions): WebhookProvider<TEvents> {
  const secrets = normalizeSecrets(options.secret);
  const name = options.name ?? "linear";

  type TKey = keyof TEvents & string;
  type TVal = TEvents[TKey];

  return {
    name,
    async verify({ rawBody, headers }) {
      const signatureHeader = headers.get("linear-signature")?.trim();
      if (!signatureHeader) {
        return err({
          code: "MISSING_SIGNATURE",
          message: "Missing required 'linear-signature' header.",
        });
      }

      const candidate = signatureHeader.toLowerCase();
      const valid = await verifyAnySecret(
        secrets,
        (secret) => hmacHex(secret, rawBody),
        [candidate],
      );

      if (!valid) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid Linear webhook signature.",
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

      const record =
        typeof parsed === "object" && parsed !== null
          ? (parsed as Record<string, unknown>)
          : undefined;
      const eventName = extractLinearEventName(parsed);

      const headerDeliveryId = headers.get("linear-delivery")?.trim();
      const payloadDeliveryId =
        record &&
        typeof record.webhookId === "string" &&
        record.webhookId.length > 0
          ? record.webhookId
          : undefined;
      const deliveryId = headerDeliveryId || payloadDeliveryId;

      return ok({
        event: eventName as TKey,
        id: deliveryId ? asWebhookId(deliveryId) : undefined,
        data: parsed as TVal,
        timestamp: undefined,
        rawBody: asRawBody(rawBody),
        headers,
      });
    },

    async sign({ payload, id }) {
      const body = typeof payload === "string" ? payload : JSON.stringify(payload);
      const deliveryId = id ?? crypto.randomUUID();
      const signature = await hmacHex(secrets[0]!, body);
      return {
        body,
        headers: {
          "content-type": "application/json",
          "linear-signature": signature,
          "linear-delivery": deliveryId,
        },
      };
    },
  };
}
