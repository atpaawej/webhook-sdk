import {
  base64ToBytes,
  hmacBase64,
  isTimestampWithinTolerance,
  verifyAnySecret,
} from "../crypto.js";
import {
  asRawBody,
  asWebhookId,
  err,
  normalizeSecrets,
  ok,
  type EventSchemaMap,
  type InferSchemaOutput,
  type SecretInput,
  type WebhookProvider,
} from "../types.js";

const DEFAULT_TOLERANCE_SECONDS = 300;
const WHSEC_PREFIX = "whsec_";
const INTEGER_RE = /^\d+$/;

export type InferEventsFromSchemas<TSchemas extends EventSchemaMap> = {
  [K in keyof TSchemas]: InferSchemaOutput<TSchemas[K]>;
};

export interface StandardWebhookOptions<
  TSchemas extends EventSchemaMap | undefined = undefined,
> {
  /** Signing secret (optionally prefixed with `whsec_`, Base64-encoded), or array for rotation. */
  readonly secret: SecretInput;
  /** Maximum allowed age/skew of `webhook-timestamp` in seconds. Defaults to `300`. Set `<= 0` to disable. */
  readonly tolerance?: number;
  /** Optional Standard Schema v1 map keyed by event name for runtime validation and type inference. */
  readonly events?: TSchemas;
  /** Provider name used in diagnostics. Defaults to `"standard"`. */
  readonly name?: string;
  /** Custom extractor for the event name from the parsed payload and headers. */
  readonly getEventName?: (payload: unknown, headers: Headers) => string;
}

function decodeStandardSecret(secret: string): Uint8Array {
  const raw = secret.startsWith(WHSEC_PREFIX)
    ? secret.slice(WHSEC_PREFIX.length)
    : secret;
  return base64ToBytes(raw);
}

function parseV1Signatures(header: string): string[] {
  const candidates: string[] = [];
  for (const part of header.trim().split(/\s+/)) {
    if (part.startsWith("v1,")) {
      const sig = part.slice(3);
      if (sig.length > 0) {
        candidates.push(sig);
      }
    }
  }
  return candidates;
}

function defaultEventName(payload: unknown): string {
  if (typeof payload === "object" && payload !== null) {
    const record = payload as Record<string, unknown>;
    if (typeof record.type === "string" && record.type.length > 0) {
      return record.type;
    }
    if (typeof record.event === "string" && record.event.length > 0) {
      return record.event;
    }
  }
  return "unknown";
}

/**
 * Standard Webhooks provider (`webhook-id`, `webhook-timestamp`, `webhook-signature`).
 * Supports optional `whsec_` prefix stripping, Base64 secret decoding, space-separated
 * multiple signatures, secret rotation, timestamp tolerance, and Standard Schema v1 validation.
 */
export function standardWebhook<
  const TSchemas extends EventSchemaMap | undefined = undefined,
>(
  options: StandardWebhookOptions<TSchemas>,
): WebhookProvider<
  TSchemas extends EventSchemaMap
    ? InferEventsFromSchemas<TSchemas>
    : Record<string, unknown>
> {
  const secrets = normalizeSecrets(options.secret);
  const tolerance = options.tolerance ?? DEFAULT_TOLERANCE_SECONDS;
  const name = options.name ?? "standard";
  const getEventName = options.getEventName ?? defaultEventName;
  const schemas = options.events;

  type TEvents = TSchemas extends EventSchemaMap
    ? InferEventsFromSchemas<TSchemas>
    : Record<string, unknown>;
  type TKey = keyof TEvents & string;
  type TVal = TEvents[TKey];

  return {
    name,
    async verify({ rawBody, headers, now }) {
      const webhookId = headers.get("webhook-id")?.trim();
      if (!webhookId) {
        return err({
          code: "MISSING_HEADER",
          message: "Missing required 'webhook-id' header.",
        });
      }

      const timestampHeader = headers.get("webhook-timestamp")?.trim();
      if (!timestampHeader) {
        return err({
          code: "MISSING_HEADER",
          message: "Missing required 'webhook-timestamp' header.",
        });
      }

      if (!INTEGER_RE.test(timestampHeader)) {
        return err({
          code: "TIMESTAMP_INVALID",
          message: `Invalid 'webhook-timestamp' header value: '${timestampHeader}'.`,
        });
      }

      const timestamp = Number(timestampHeader);
      if (!isTimestampWithinTolerance(timestamp, tolerance, now)) {
        return err({
          code: "TIMESTAMP_EXPIRED",
          message: `Webhook timestamp ${timestamp} is outside tolerance of ${tolerance}s.`,
        });
      }

      const signatureHeader = headers.get("webhook-signature")?.trim();
      if (!signatureHeader) {
        return err({
          code: "MISSING_SIGNATURE",
          message: "Missing required 'webhook-signature' header.",
        });
      }

      const candidates = parseV1Signatures(signatureHeader);
      if (candidates.length === 0) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "No valid 'v1' signature found in 'webhook-signature' header.",
        });
      }

      const signedPayload = `${webhookId}.${timestampHeader}.${rawBody}`;
      const valid = await verifyAnySecret(
        secrets,
        (secret) => hmacBase64(decodeStandardSecret(secret), signedPayload),
        candidates,
      );

      if (!valid) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid Standard Webhooks signature.",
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

      const eventName = getEventName(parsed, headers);
      let data: unknown = parsed;

      const schema = schemas?.[eventName];
      if (schema) {
        const result = await schema["~standard"].validate(parsed);
        if (result.issues) {
          return err({
            code: "SCHEMA_VALIDATION_FAILED",
            message: `Payload failed schema validation for event '${eventName}'.`,
            cause: result.issues,
          });
        }
        data = result.value;
      }

      return ok({
        event: eventName as TKey,
        id: asWebhookId(webhookId),
        data: data as TVal,
        timestamp,
        rawBody: asRawBody(rawBody),
        headers,
      });
    },

    async sign({ payload, id, timestamp }) {
      const body = typeof payload === "string" ? payload : JSON.stringify(payload);
      const webhookId = id ?? `msg_${crypto.randomUUID()}`;
      const ts = timestamp ?? Math.floor(Date.now() / 1000);
      const signature = await hmacBase64(
        decodeStandardSecret(secrets[0]!),
        `${webhookId}.${ts}.${body}`,
      );
      return {
        body,
        headers: {
          "content-type": "application/json",
          "webhook-id": webhookId,
          "webhook-timestamp": String(ts),
          "webhook-signature": `v1,${signature}`,
        },
      };
    },
  };
}
