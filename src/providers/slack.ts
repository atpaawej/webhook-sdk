import {
  hmacHex,
  isTimestampWithinTolerance,
  verifyAnySecret,
} from "../crypto.js";
import {
  asRawBody,
  asWebhookId,
  err,
  normalizeSecrets,
  ok,
  type SecretInput,
  type WebhookProvider,
} from "../types.js";

const DEFAULT_TOLERANCE_SECONDS = 300;
const SIGNATURE_PREFIX = "v0=";
const INTEGER_RE = /^\d+$/;

export interface SlackWebhookOptions {
  /** Slack signing secret, or array for zero-downtime rotation. */
  readonly secret: SecretInput;
  /** Maximum allowed age/skew of `x-slack-request-timestamp` in seconds. Defaults to `300`. Set `<= 0` to disable. */
  readonly tolerance?: number;
  /** Provider name used in diagnostics. Defaults to `"slack"`. */
  readonly name?: string;
}

function extractSlackEventName(payload: unknown): string {
  if (typeof payload === "object" && payload !== null) {
    const record = payload as Record<string, unknown>;
    if (typeof record.event === "object" && record.event !== null) {
      const inner = record.event as Record<string, unknown>;
      if (typeof inner.type === "string" && inner.type.length > 0) {
        return inner.type;
      }
    }
    if (typeof record.type === "string" && record.type.length > 0) {
      return record.type;
    }
  }
  return "unknown";
}

/**
 * Slack webhook provider (`x-slack-signature`: `v0=<hex>`, `x-slack-request-timestamp`).
 * Signs `v0:${ts}:${rawBody}` with HMAC-SHA256 hex, enforces timestamp tolerance (default 300s),
 * extracts event name from `payload.event?.type ?? payload.type`, and supports secret rotation.
 */
export function slack<
  TEvents extends Record<string, unknown> = Record<string, unknown>,
>(options: SlackWebhookOptions): WebhookProvider<TEvents> {
  const secrets = normalizeSecrets(options.secret);
  const tolerance = options.tolerance ?? DEFAULT_TOLERANCE_SECONDS;
  const name = options.name ?? "slack";

  type TKey = keyof TEvents & string;
  type TVal = TEvents[TKey];

  return {
    name,
    async verify({ rawBody, headers, now }) {
      const signatureHeader = headers.get("x-slack-signature")?.trim();
      if (!signatureHeader) {
        return err({
          code: "MISSING_SIGNATURE",
          message: "Missing required 'x-slack-signature' header.",
        });
      }

      if (!signatureHeader.startsWith(SIGNATURE_PREFIX)) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid 'x-slack-signature' header format; expected 'v0=<hex>'.",
        });
      }

      const candidate = signatureHeader.slice(SIGNATURE_PREFIX.length).toLowerCase();
      if (!candidate) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Empty signature digest in 'x-slack-signature' header.",
        });
      }

      const timestampHeader = headers.get("x-slack-request-timestamp")?.trim();
      if (!timestampHeader) {
        return err({
          code: "MISSING_HEADER",
          message: "Missing required 'x-slack-request-timestamp' header.",
        });
      }

      if (!INTEGER_RE.test(timestampHeader)) {
        return err({
          code: "TIMESTAMP_INVALID",
          message: `Invalid 'x-slack-request-timestamp' header value: '${timestampHeader}'.`,
        });
      }

      const timestamp = Number(timestampHeader);
      if (!isTimestampWithinTolerance(timestamp, tolerance, now)) {
        return err({
          code: "TIMESTAMP_EXPIRED",
          message: `Slack webhook timestamp ${timestamp} is outside tolerance of ${tolerance}s.`,
        });
      }

      const signedPayload = `v0:${timestampHeader}:${rawBody}`;
      const valid = await verifyAnySecret(
        secrets,
        (secret) => hmacHex(secret, signedPayload),
        [candidate],
      );

      if (!valid) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid Slack webhook signature.",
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
      const eventName = extractSlackEventName(parsed);
      const eventId =
        record && typeof record.event_id === "string" && record.event_id.length > 0
          ? asWebhookId(record.event_id)
          : undefined;

      return ok({
        event: eventName as TKey,
        id: eventId,
        data: parsed as TVal,
        timestamp,
        rawBody: asRawBody(rawBody),
        headers,
      });
    },

    async sign({ payload, timestamp }) {
      const body = typeof payload === "string" ? payload : JSON.stringify(payload);
      const ts = timestamp ?? Math.floor(Date.now() / 1000);
      const signature = await hmacHex(secrets[0]!, `v0:${ts}:${body}`);
      return {
        body,
        headers: {
          "content-type": "application/json",
          "x-slack-request-timestamp": String(ts),
          "x-slack-signature": `${SIGNATURE_PREFIX}${signature}`,
        },
      };
    },
  };
}
