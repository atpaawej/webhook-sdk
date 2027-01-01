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

const SIGNATURE_PREFIX = "sha256=";

export interface GitHubWebhookOptions {
  /** GitHub webhook secret, or array for zero-downtime rotation. */
  readonly secret: SecretInput;
  /** Provider name used in diagnostics. Defaults to `"github"`. */
  readonly name?: string;
}

/**
 * GitHub webhook provider (`x-hub-signature-256`: `sha256=<hex>`,
 * event name from `x-github-event`, delivery ID from `x-github-delivery`).
 * Supports secret rotation.
 */
export function github<
  TEvents extends Record<string, unknown> = Record<string, unknown>,
>(options: GitHubWebhookOptions): WebhookProvider<TEvents> {
  const secrets = normalizeSecrets(options.secret);
  const name = options.name ?? "github";

  type TKey = keyof TEvents & string;
  type TVal = TEvents[TKey];

  return {
    name,
    async verify({ rawBody, headers }) {
      const signatureHeader = headers.get("x-hub-signature-256")?.trim();
      if (!signatureHeader) {
        return err({
          code: "MISSING_SIGNATURE",
          message: "Missing required 'x-hub-signature-256' header.",
        });
      }

      if (!signatureHeader.startsWith(SIGNATURE_PREFIX)) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid 'x-hub-signature-256' header format; expected 'sha256=<hex>'.",
        });
      }

      const candidate = signatureHeader.slice(SIGNATURE_PREFIX.length).toLowerCase();
      if (!candidate) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Empty signature digest in 'x-hub-signature-256' header.",
        });
      }

      const eventName = headers.get("x-github-event")?.trim();
      if (!eventName) {
        return err({
          code: "MISSING_HEADER",
          message: "Missing required 'x-github-event' header.",
        });
      }

      const valid = await verifyAnySecret(
        secrets,
        (secret) => hmacHex(secret, rawBody),
        [candidate],
      );

      if (!valid) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid GitHub webhook signature.",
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

      const deliveryHeader = headers.get("x-github-delivery")?.trim();

      return ok({
        event: eventName as TKey,
        id: deliveryHeader ? asWebhookId(deliveryHeader) : undefined,
        data: parsed as TVal,
        timestamp: undefined,
        rawBody: asRawBody(rawBody),
        headers,
      });
    },

    async sign({ event, payload, id }) {
      const body = typeof payload === "string" ? payload : JSON.stringify(payload);
      const deliveryId = id ?? crypto.randomUUID();
      const signature = await hmacHex(secrets[0]!, body);
      return {
        body,
        headers: {
          "content-type": "application/json",
          "x-github-event": event,
          "x-github-delivery": deliveryId,
          "x-hub-signature-256": `${SIGNATURE_PREFIX}${signature}`,
        },
      };
    },
  };
}
