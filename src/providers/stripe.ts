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
const INTEGER_RE = /^\d+$/;

export interface StripeWebhookOptions {
  /** Stripe webhook signing secret (`whsec_...`), or array for zero-downtime rotation. */
  readonly secret: SecretInput;
  /** Maximum allowed age/skew of `t` timestamp in seconds. Defaults to `300`. Set `<= 0` to disable. */
  readonly tolerance?: number;
  /** Provider name used in diagnostics. Defaults to `"stripe"`. */
  readonly name?: string;
}

interface ParsedStripeSignature {
  readonly timestampRaw: string | undefined;
  readonly signatures: string[];
}

function parseStripeSignatureHeader(header: string): ParsedStripeSignature {
  let timestampRaw: string | undefined;
  const signatures: string[] = [];

  for (const part of header.split(",")) {
    const trimmed = part.trim();
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex <= 0) continue;

    const key = trimmed.slice(0, eqIndex).trim();
    const value = trimmed.slice(eqIndex + 1).trim();
    if (!value) continue;

    if (key === "t" && timestampRaw === undefined) {
      timestampRaw = value;
    } else if (key === "v1") {
      signatures.push(value.toLowerCase());
    }
  }

  return { timestampRaw, signatures };
}

/**
 * Stripe webhook provider (`stripe-signature`: `t=<ts>,v1=<hex>,...`).
 * Signs `${t}.${rawBody}` with HMAC-SHA256 hex, enforces timestamp tolerance (default 300s),
 * and supports secret rotation.
 */
export function stripe<
  TEvents extends Record<string, unknown> = Record<string, unknown>,
>(options: StripeWebhookOptions): WebhookProvider<TEvents> {
  const secrets = normalizeSecrets(options.secret);
  const tolerance = options.tolerance ?? DEFAULT_TOLERANCE_SECONDS;
  const name = options.name ?? "stripe";

  type TKey = keyof TEvents & string;
  type TVal = TEvents[TKey];

  return {
    name,
    async verify({ rawBody, headers, now }) {
      const signatureHeader = headers.get("stripe-signature")?.trim();
      if (!signatureHeader) {
        return err({
          code: "MISSING_SIGNATURE",
          message: "Missing required 'stripe-signature' header.",
        });
      }

      const { timestampRaw, signatures } =
        parseStripeSignatureHeader(signatureHeader);

      if (!timestampRaw) {
        return err({
          code: "TIMESTAMP_INVALID",
          message: "Missing timestamp ('t=') in 'stripe-signature' header.",
        });
      }

      if (!INTEGER_RE.test(timestampRaw)) {
        return err({
          code: "TIMESTAMP_INVALID",
          message: `Invalid timestamp ('t=${timestampRaw}') in 'stripe-signature' header.`,
        });
      }

      const timestamp = Number(timestampRaw);
      if (!isTimestampWithinTolerance(timestamp, tolerance, now)) {
        return err({
          code: "TIMESTAMP_EXPIRED",
          message: `Stripe webhook timestamp ${timestamp} is outside tolerance of ${tolerance}s.`,
        });
      }

      if (signatures.length === 0) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "No 'v1' signature found in 'stripe-signature' header.",
        });
      }

      const signedPayload = `${timestampRaw}.${rawBody}`;
      const valid = await verifyAnySecret(
        secrets,
        (secret) => hmacHex(secret, signedPayload),
        signatures,
      );

      if (!valid) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid Stripe webhook signature.",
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
      const eventName =
        record && typeof record.type === "string" && record.type.length > 0
          ? record.type
          : "unknown";
      const eventId =
        record && typeof record.id === "string" && record.id.length > 0
          ? asWebhookId(record.id)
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
      const signature = await hmacHex(secrets[0]!, `${ts}.${body}`);
      return {
        body,
        headers: {
          "content-type": "application/json",
          "stripe-signature": `t=${ts},v1=${signature}`,
        },
      };
    },
  };
}
