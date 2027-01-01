import { describe, expect, expectTypeOf, it } from "vitest";
import { bytesToBase64, hmacBase64, hmacHex } from "../src/crypto.js";
import {
  github,
  linear,
  shopify,
  slack,
  standardWebhook,
  stripe,
} from "../src/providers/index.js";
import type {
  EventData,
  EventKey,
  ProviderEvents,
  StandardSchemaV1,
} from "../src/types.js";

const NOW = 1_700_000_000;

function makeSchema<T>(
  parse: (value: unknown) => { ok: true; value: T } | { ok: false; message: string },
): StandardSchemaV1<unknown, T> {
  return {
    "~standard": {
      version: 1,
      vendor: "test",
      validate(value) {
        const res = parse(value);
        if (res.ok) return { value: res.value };
        return { issues: [{ message: res.message }] };
      },
    },
  };
}

describe("standardWebhook", () => {
  const rawKeyBytes = new TextEncoder().encode("super-secret-standard-key-bytes!");
  const base64Secret = bytesToBase64(rawKeyBytes);
  const whsecSecret = `whsec_${base64Secret}`;
  const altKeyBytes = new TextEncoder().encode("rotated-standard-key-bytes-1234!");
  const altWhsecSecret = `whsec_${bytesToBase64(altKeyBytes)}`;

  it("verifies a valid signature with whsec_ prefix via sign()", async () => {
    const provider = standardWebhook({ secret: whsecSecret });
    const payload = { type: "user.created", data: { id: "usr_1" } };
    const signed = await provider.sign!({
      event: "user.created",
      payload,
      id: "msg_123",
      timestamp: NOW,
    });

    const result = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.event).toBe("user.created");
    expect(result.value.id).toBe("msg_123");
    expect(result.value.timestamp).toBe(NOW);
    expect(result.value.data).toEqual(payload);
    expect(result.value.rawBody).toBe(signed.body);
  });

  it("supports base64 secret without whsec_ prefix", async () => {
    const provider = standardWebhook({ secret: base64Secret });
    const payload = { event: "order.paid", total: 42 };
    const body = JSON.stringify(payload);
    const id = "msg_no_prefix";
    const sig = await hmacBase64(rawKeyBytes, `${id}.${NOW}.${body}`);

    const result = await provider.verify({
      rawBody: body,
      headers: new Headers({
        "webhook-id": id,
        "webhook-timestamp": String(NOW),
        "webhook-signature": `v1,${sig}`,
      }),
      now: NOW,
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.event).toBe("order.paid");
    }
  });

  it("supports space-separated multiple signatures", async () => {
    const provider = standardWebhook({ secret: whsecSecret });
    const body = JSON.stringify({ type: "ping" });
    const id = "msg_multi";
    const badSig = await hmacBase64(altKeyBytes, `${id}.${NOW}.${body}`);
    const goodSig = await hmacBase64(rawKeyBytes, `${id}.${NOW}.${body}`);

    const result = await provider.verify({
      rawBody: body,
      headers: new Headers({
        "webhook-id": id,
        "webhook-timestamp": String(NOW),
        "webhook-signature": `v1,${badSig} v2,ignored v1,${goodSig}`,
      }),
      now: NOW,
    });

    expect(result.ok).toBe(true);
  });

  it("supports secret rotation", async () => {
    const senderOld = standardWebhook({ secret: altWhsecSecret });
    const receiver = standardWebhook({ secret: [whsecSecret, altWhsecSecret] });

    const signed = await senderOld.sign!({
      event: "user.updated",
      payload: { type: "user.updated" },
      id: "msg_rot",
      timestamp: NOW,
    });

    const result = await receiver.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });

    expect(result.ok).toBe(true);
  });

  it("rejects tampered body and wrong secret", async () => {
    const provider = standardWebhook({ secret: whsecSecret });
    const signed = await provider.sign!({
      event: "user.created",
      payload: { type: "user.created", data: { id: "1" } },
      timestamp: NOW,
    });

    const tampered = await provider.verify({
      rawBody: JSON.stringify({ type: "user.created", data: { id: "2" } }),
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.error.code).toBe("INVALID_SIGNATURE");

    const wrongSecret = await standardWebhook({ secret: altWhsecSecret }).verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) expect(wrongSecret.error.code).toBe("INVALID_SIGNATURE");
  });

  it("rejects expired or invalid timestamps", async () => {
    const provider = standardWebhook({ secret: whsecSecret, tolerance: 300 });
    const signed = await provider.sign!({
      event: "user.created",
      payload: { type: "user.created" },
      timestamp: NOW - 301,
    });

    const expired = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.error.code).toBe("TIMESTAMP_EXPIRED");

    const invalid = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({
        ...signed.headers,
        "webhook-timestamp": "not-a-number",
      }),
      now: NOW,
    });
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) expect(invalid.error.code).toBe("TIMESTAMP_INVALID");
  });

  it("rejects missing headers, missing v1 signature, and malformed JSON", async () => {
    const provider = standardWebhook({ secret: whsecSecret });
    const body = JSON.stringify({ type: "test" });
    const sig = await hmacBase64(rawKeyBytes, `msg_1.${NOW}.${body}`);

    const noId = await provider.verify({
      rawBody: body,
      headers: new Headers({
        "webhook-timestamp": String(NOW),
        "webhook-signature": `v1,${sig}`,
      }),
      now: NOW,
    });
    expect(noId.ok).toBe(false);
    if (!noId.ok) expect(noId.error.code).toBe("MISSING_HEADER");

    const noTs = await provider.verify({
      rawBody: body,
      headers: new Headers({
        "webhook-id": "msg_1",
        "webhook-signature": `v1,${sig}`,
      }),
      now: NOW,
    });
    expect(noTs.ok).toBe(false);
    if (!noTs.ok) expect(noTs.error.code).toBe("MISSING_HEADER");

    const noSig = await provider.verify({
      rawBody: body,
      headers: new Headers({
        "webhook-id": "msg_1",
        "webhook-timestamp": String(NOW),
      }),
      now: NOW,
    });
    expect(noSig.ok).toBe(false);
    if (!noSig.ok) expect(noSig.error.code).toBe("MISSING_SIGNATURE");

    const badSigVersion = await provider.verify({
      rawBody: body,
      headers: new Headers({
        "webhook-id": "msg_1",
        "webhook-timestamp": String(NOW),
        "webhook-signature": `v2,${sig}`,
      }),
      now: NOW,
    });
    expect(badSigVersion.ok).toBe(false);
    if (!badSigVersion.ok) expect(badSigVersion.error.code).toBe("INVALID_SIGNATURE");

    const badJson = await provider.sign!({
      event: "test",
      payload: "{not json",
      timestamp: NOW,
    });
    const malformed = await provider.verify({
      rawBody: badJson.body,
      headers: new Headers(badJson.headers),
      now: NOW,
    });
    expect(malformed.ok).toBe(false);
    if (!malformed.ok) expect(malformed.error.code).toBe("INVALID_PAYLOAD");
  });

  it("validates payloads with Standard Schema v1 and infers event types", async () => {
    const userCreatedSchema = makeSchema((value) => {
      if (
        typeof value === "object" &&
        value !== null &&
        "type" in value &&
        (value as { type: unknown }).type === "user.created" &&
        "data" in value &&
        typeof (value as { data: unknown }).data === "object" &&
        (value as { data: { id?: unknown } }).data !== null &&
        typeof (value as { data: { id?: unknown } }).data.id === "string"
      ) {
        const v = value as { type: "user.created"; data: { id: string } };
        return { ok: true, value: { ...v, validated: true as const } };
      }
      return { ok: false, message: "Expected user.created with data.id string" };
    });

    const userDeletedSchema = makeSchema((value) => {
      if (
        typeof value === "object" &&
        value !== null &&
        "userId" in value &&
        typeof (value as { userId: unknown }).userId === "string"
      ) {
        return { ok: true, value: { type: "user.deleted" as const, userId: (value as { userId: string }).userId } };
      }
      return { ok: false, message: "Expected userId string" };
    });

    const provider = standardWebhook({
      secret: whsecSecret,
      events: {
        "user.created": userCreatedSchema,
        "user.deleted": userDeletedSchema,
      },
    });

    // Type-level assertions using const type param inference
    type Events = ProviderEvents<typeof provider>;
    expectTypeOf<Events>().toEqualTypeOf<{
      readonly "user.created": {
        type: "user.created";
        data: { id: string };
        validated: true;
      };
      readonly "user.deleted": {
        type: "user.deleted";
        userId: string;
      };
    }>();

    type Providers = { app: typeof provider };
    expectTypeOf<EventKey<Providers>>().toEqualTypeOf<
      "app:user.created" | "app:user.deleted"
    >();
    expectTypeOf<EventData<Providers, "app:user.created">>().toEqualTypeOf<{
      type: "user.created";
      data: { id: string };
      validated: true;
    }>();
    expectTypeOf<EventData<Providers, "app:user.deleted">>().toEqualTypeOf<{
      type: "user.deleted";
      userId: string;
    }>();

    const validSigned = await provider.sign!({
      event: "user.created",
      payload: { type: "user.created", data: { id: "u_1" } },
      timestamp: NOW,
    });
    const validResult = await provider.verify({
      rawBody: validSigned.body,
      headers: new Headers(validSigned.headers),
      now: NOW,
    });
    expect(validResult.ok).toBe(true);
    if (validResult.ok) {
      expect(validResult.value.data).toEqual({
        type: "user.created",
        data: { id: "u_1" },
        validated: true,
      });
    }

    const invalidSigned = await provider.sign!({
      event: "user.created",
      payload: { type: "user.created", data: { id: 123 } },
      timestamp: NOW,
    });
    const invalidResult = await provider.verify({
      rawBody: invalidSigned.body,
      headers: new Headers(invalidSigned.headers),
      now: NOW,
    });
    expect(invalidResult.ok).toBe(false);
    if (!invalidResult.ok) {
      expect(invalidResult.error.code).toBe("SCHEMA_VALIDATION_FAILED");
      expect(invalidResult.error.cause).toEqual([
        { message: "Expected user.created with data.id string" },
      ]);
    }
  });
});

describe("stripe", () => {
  const secret = "whsec_stripe_primary";
  const oldSecret = "whsec_stripe_old";

  it("verifies a valid signature via sign()", async () => {
    const provider = stripe({ secret });
    const payload = { id: "evt_123", type: "invoice.paid", data: { amount: 1000 } };
    const signed = await provider.sign!({
      event: "invoice.paid",
      payload,
      timestamp: NOW,
    });

    const result = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.event).toBe("invoice.paid");
    expect(result.value.id).toBe("evt_123");
    expect(result.value.timestamp).toBe(NOW);
    expect(result.value.data).toEqual(payload);
  });

  it("supports multiple v1 signatures and secret rotation", async () => {
    const provider = stripe({ secret: [secret, oldSecret] });
    const body = JSON.stringify({ id: "evt_rot", type: "charge.succeeded" });
    const sigOld = await hmacHex(oldSecret, `${NOW}.${body}`);

    const result = await provider.verify({
      rawBody: body,
      headers: new Headers({
        "stripe-signature": `t=${NOW},v1=deadbeef,v1=${sigOld},v0=ignored`,
      }),
      now: NOW,
    });

    expect(result.ok).toBe(true);
  });

  it("rejects tampered body, wrong secret, expired/invalid timestamp, missing headers, and malformed JSON", async () => {
    const provider = stripe({ secret, tolerance: 300 });
    const signed = await provider.sign!({
      event: "invoice.paid",
      payload: { id: "evt_1", type: "invoice.paid" },
      timestamp: NOW,
    });

    const tampered = await provider.verify({
      rawBody: JSON.stringify({ id: "evt_2", type: "invoice.paid" }),
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.error.code).toBe("INVALID_SIGNATURE");

    const wrongSecret = await stripe({ secret: oldSecret }).verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) expect(wrongSecret.error.code).toBe("INVALID_SIGNATURE");

    const expired = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW + 301,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.error.code).toBe("TIMESTAMP_EXPIRED");

    const missingHeader = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(),
      now: NOW,
    });
    expect(missingHeader.ok).toBe(false);
    if (!missingHeader.ok) expect(missingHeader.error.code).toBe("MISSING_SIGNATURE");

    const missingT = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "stripe-signature": "v1=abc" }),
      now: NOW,
    });
    expect(missingT.ok).toBe(false);
    if (!missingT.ok) expect(missingT.error.code).toBe("TIMESTAMP_INVALID");

    const missingV1 = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "stripe-signature": `t=${NOW}` }),
      now: NOW,
    });
    expect(missingV1.ok).toBe(false);
    if (!missingV1.ok) expect(missingV1.error.code).toBe("INVALID_SIGNATURE");

    const badJsonSigned = await provider.sign!({
      event: "invoice.paid",
      payload: "{invalid",
      timestamp: NOW,
    });
    const badJson = await provider.verify({
      rawBody: badJsonSigned.body,
      headers: new Headers(badJsonSigned.headers),
      now: NOW,
    });
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.error.code).toBe("INVALID_PAYLOAD");
  });
});

describe("github", () => {
  const secret = "gh_secret_1";
  const oldSecret = "gh_secret_old";

  it("verifies a valid signature and extracts event and delivery ID", async () => {
    const provider = github({ secret });
    const payload = { action: "opened", number: 42 };
    const signed = await provider.sign!({
      event: "pull_request",
      payload,
      id: "deliv_123",
    });

    const result = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.event).toBe("pull_request");
    expect(result.value.id).toBe("deliv_123");
    expect(result.value.timestamp).toBeUndefined();
    expect(result.value.data).toEqual(payload);
  });

  it("supports secret rotation", async () => {
    const sender = github({ secret: oldSecret });
    const receiver = github({ secret: [secret, oldSecret] });
    const signed = await sender.sign!({ event: "push", payload: { ref: "refs/heads/main" } });

    const result = await receiver.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });
    expect(result.ok).toBe(true);
  });

  it("rejects tampered body, wrong secret, missing headers, bad prefix, and malformed JSON", async () => {
    const provider = github({ secret });
    const signed = await provider.sign!({ event: "push", payload: { ok: true } });

    const tampered = await provider.verify({
      rawBody: JSON.stringify({ ok: false }),
      headers: new Headers(signed.headers),
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.error.code).toBe("INVALID_SIGNATURE");

    const wrongSecret = await github({ secret: oldSecret }).verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) expect(wrongSecret.error.code).toBe("INVALID_SIGNATURE");

    const noSig = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "x-github-event": "push" }),
    });
    expect(noSig.ok).toBe(false);
    if (!noSig.ok) expect(noSig.error.code).toBe("MISSING_SIGNATURE");

    const noEvent = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "x-hub-signature-256": signed.headers["x-hub-signature-256"]! }),
    });
    expect(noEvent.ok).toBe(false);
    if (!noEvent.ok) expect(noEvent.error.code).toBe("MISSING_HEADER");

    const badPrefix = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ ...signed.headers, "x-hub-signature-256": "sha1=abc" }),
    });
    expect(badPrefix.ok).toBe(false);
    if (!badPrefix.ok) expect(badPrefix.error.code).toBe("INVALID_SIGNATURE");

    const badJsonSigned = await provider.sign!({ event: "push", payload: "not-json" });
    const badJson = await provider.verify({
      rawBody: badJsonSigned.body,
      headers: new Headers(badJsonSigned.headers),
    });
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.error.code).toBe("INVALID_PAYLOAD");
  });
});

describe("shopify", () => {
  const secret = "shpss_primary";
  const oldSecret = "shpss_old";

  it("verifies a valid base64 signature and extracts topic and webhook ID", async () => {
    const provider = shopify({ secret });
    const payload = { id: 99, total_price: "19.99" };
    const signed = await provider.sign!({
      event: "orders/create",
      payload,
      id: "shop_wh_1",
    });

    const result = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.event).toBe("orders/create");
    expect(result.value.id).toBe("shop_wh_1");
    expect(result.value.data).toEqual(payload);
  });

  it("supports secret rotation", async () => {
    const sender = shopify({ secret: oldSecret });
    const receiver = shopify({ secret: [secret, oldSecret] });
    const signed = await sender.sign!({ event: "orders/paid", payload: { id: 1 } });

    const result = await receiver.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });
    expect(result.ok).toBe(true);
  });

  it("rejects tampered body, wrong secret, missing headers, and malformed JSON", async () => {
    const provider = shopify({ secret });
    const signed = await provider.sign!({ event: "orders/create", payload: { id: 1 } });

    const tampered = await provider.verify({
      rawBody: JSON.stringify({ id: 2 }),
      headers: new Headers(signed.headers),
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.error.code).toBe("INVALID_SIGNATURE");

    const wrongSecret = await shopify({ secret: oldSecret }).verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) expect(wrongSecret.error.code).toBe("INVALID_SIGNATURE");

    const noSig = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "x-shopify-topic": "orders/create" }),
    });
    expect(noSig.ok).toBe(false);
    if (!noSig.ok) expect(noSig.error.code).toBe("MISSING_SIGNATURE");

    const noTopic = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "x-shopify-hmac-sha256": signed.headers["x-shopify-hmac-sha256"]! }),
    });
    expect(noTopic.ok).toBe(false);
    if (!noTopic.ok) expect(noTopic.error.code).toBe("MISSING_HEADER");

    const badJsonSigned = await provider.sign!({ event: "orders/create", payload: "{" });
    const badJson = await provider.verify({
      rawBody: badJsonSigned.body,
      headers: new Headers(badJsonSigned.headers),
    });
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.error.code).toBe("INVALID_PAYLOAD");
  });
});

describe("slack", () => {
  const secret = "slack_signing_secret";
  const oldSecret = "slack_old_secret";

  it("verifies a valid signature and extracts payload.event.type ?? payload.type", async () => {
    const provider = slack({ secret });
    const eventPayload = {
      type: "event_callback",
      event_id: "Ev123",
      event: { type: "app_mention", text: "hi" },
    };
    const signed1 = await provider.sign!({
      event: "app_mention",
      payload: eventPayload,
      timestamp: NOW,
    });
    const res1 = await provider.verify({
      rawBody: signed1.body,
      headers: new Headers(signed1.headers),
      now: NOW,
    });
    expect(res1.ok).toBe(true);
    if (res1.ok) {
      expect(res1.value.event).toBe("app_mention");
      expect(res1.value.id).toBe("Ev123");
      expect(res1.value.timestamp).toBe(NOW);
    }

    const challengePayload = { type: "url_verification", challenge: "abc" };
    const signed2 = await provider.sign!({
      event: "url_verification",
      payload: challengePayload,
      timestamp: NOW,
    });
    const res2 = await provider.verify({
      rawBody: signed2.body,
      headers: new Headers(signed2.headers),
      now: NOW,
    });
    expect(res2.ok).toBe(true);
    if (res2.ok) {
      expect(res2.value.event).toBe("url_verification");
    }
  });

  it("supports secret rotation", async () => {
    const sender = slack({ secret: oldSecret });
    const receiver = slack({ secret: [secret, oldSecret] });
    const signed = await sender.sign!({
      event: "message",
      payload: { type: "event_callback", event: { type: "message" } },
      timestamp: NOW,
    });

    const res = await receiver.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(res.ok).toBe(true);
  });

  it("rejects tampered body, wrong secret, expired/invalid timestamp, missing headers, and malformed JSON", async () => {
    const provider = slack({ secret, tolerance: 300 });
    const signed = await provider.sign!({
      event: "message",
      payload: { type: "event_callback", event: { type: "message" } },
      timestamp: NOW,
    });

    const tampered = await provider.verify({
      rawBody: JSON.stringify({ type: "event_callback", event: { type: "edited" } }),
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.error.code).toBe("INVALID_SIGNATURE");

    const wrongSecret = await slack({ secret: oldSecret }).verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW,
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) expect(wrongSecret.error.code).toBe("INVALID_SIGNATURE");

    const expired = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
      now: NOW + 301,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.error.code).toBe("TIMESTAMP_EXPIRED");

    const noSig = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "x-slack-request-timestamp": String(NOW) }),
      now: NOW,
    });
    expect(noSig.ok).toBe(false);
    if (!noSig.ok) expect(noSig.error.code).toBe("MISSING_SIGNATURE");

    const noTs = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ "x-slack-signature": signed.headers["x-slack-signature"]! }),
      now: NOW,
    });
    expect(noTs.ok).toBe(false);
    if (!noTs.ok) expect(noTs.error.code).toBe("MISSING_HEADER");

    const badTs = await provider.verify({
      rawBody: signed.body,
      headers: new Headers({ ...signed.headers, "x-slack-request-timestamp": "abc" }),
      now: NOW,
    });
    expect(badTs.ok).toBe(false);
    if (!badTs.ok) expect(badTs.error.code).toBe("TIMESTAMP_INVALID");

    const badJsonSigned = await provider.sign!({
      event: "message",
      payload: "{{bad",
      timestamp: NOW,
    });
    const badJson = await provider.verify({
      rawBody: badJsonSigned.body,
      headers: new Headers(badJsonSigned.headers),
      now: NOW,
    });
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.error.code).toBe("INVALID_PAYLOAD");
  });
});

describe("linear", () => {
  const secret = "lin_wh_secret";
  const oldSecret = "lin_wh_old";

  it("verifies a valid signature and builds event name from type + optional action", async () => {
    const provider = linear({ secret });
    const signed1 = await provider.sign!({
      event: "Issue.create",
      payload: { type: "Issue", action: "create", webhookId: "wh_payload_1" },
      id: "hdr_deliv_1",
    });

    const res1 = await provider.verify({
      rawBody: signed1.body,
      headers: new Headers(signed1.headers),
    });
    expect(res1.ok).toBe(true);
    if (res1.ok) {
      expect(res1.value.event).toBe("Issue.create");
      expect(res1.value.id).toBe("hdr_deliv_1");
    }

    // Falls back to payload.webhookId when linear-delivery header is absent
    const body = JSON.stringify({ type: "IssueLabel", webhookId: "wh_payload_2" });
    const sig = await hmacHex(secret, body);
    const res2 = await provider.verify({
      rawBody: body,
      headers: new Headers({ "linear-signature": sig }),
    });
    expect(res2.ok).toBe(true);
    if (res2.ok) {
      expect(res2.value.event).toBe("IssueLabel");
      expect(res2.value.id).toBe("wh_payload_2");
    }
  });

  it("supports secret rotation", async () => {
    const sender = linear({ secret: oldSecret });
    const receiver = linear({ secret: [secret, oldSecret] });
    const signed = await sender.sign!({
      event: "Comment.update",
      payload: { type: "Comment", action: "update" },
    });

    const res = await receiver.verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });
    expect(res.ok).toBe(true);
  });

  it("rejects tampered body, wrong secret, missing signature, and malformed JSON", async () => {
    const provider = linear({ secret });
    const signed = await provider.sign!({
      event: "Issue.create",
      payload: { type: "Issue", action: "create" },
    });

    const tampered = await provider.verify({
      rawBody: JSON.stringify({ type: "Issue", action: "remove" }),
      headers: new Headers(signed.headers),
    });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.error.code).toBe("INVALID_SIGNATURE");

    const wrongSecret = await linear({ secret: oldSecret }).verify({
      rawBody: signed.body,
      headers: new Headers(signed.headers),
    });
    expect(wrongSecret.ok).toBe(false);
    if (!wrongSecret.ok) expect(wrongSecret.error.code).toBe("INVALID_SIGNATURE");

    const noSig = await provider.verify({
      rawBody: signed.body,
      headers: new Headers(),
    });
    expect(noSig.ok).toBe(false);
    if (!noSig.ok) expect(noSig.error.code).toBe("MISSING_SIGNATURE");

    const badJsonSigned = await provider.sign!({
      event: "Issue.create",
      payload: "[bad",
    });
    const badJson = await provider.verify({
      rawBody: badJsonSigned.body,
      headers: new Headers(badJsonSigned.headers),
    });
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.error.code).toBe("INVALID_PAYLOAD");
  });
});
