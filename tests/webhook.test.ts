import { describe, expect, expectTypeOf, it, vi } from "vitest";
import {
  NonRetryableError,
  RetryableError,
  WebhookConfigError,
  WebhookVerificationError,
  asRawBody,
  asWebhookId,
  createWebhook,
  err,
  memoryIdempotency,
  ok,
} from "../src/index.js";
import type { EventKey, WebhookProvider } from "../src/index.js";
import { createSignedRequest, createTestWebhook } from "../src/testing.js";
import { hmacHex, timingSafeEqual } from "../src/crypto.js";

interface BillingEvents {
  [key: string]: unknown;
  "invoice.paid": { invoiceId: string; amount: number };
  "customer.deleted": { customerId: string };
}

interface GitEvents {
  [key: string]: unknown;
  push: { repo: string; commits: number };
}

function createMockProvider<TEvents extends Record<string, unknown>>(
  name: string,
  secret: string,
): WebhookProvider<TEvents> {
  return {
    name,
    async verify({ rawBody, headers }) {
      const signature = headers.get("x-mock-signature");
      if (!signature) {
        return err({
          code: "MISSING_SIGNATURE",
          message: "Missing x-mock-signature header.",
        });
      }
      const expected = await hmacHex(secret, rawBody, "SHA-256");
      if (!timingSafeEqual(expected, signature)) {
        return err({
          code: "INVALID_SIGNATURE",
          message: "Invalid signature.",
        });
      }
      let parsed: { event: keyof TEvents & string; data: TEvents[keyof TEvents & string] };
      try {
        parsed = JSON.parse(rawBody);
      } catch (cause) {
        return err({
          code: "INVALID_PAYLOAD",
          message: "Invalid JSON payload.",
          cause,
        });
      }
      const id = headers.get("x-mock-id");
      const ts = headers.get("x-mock-timestamp");
      return ok({
        event: parsed.event,
        id: id ? asWebhookId(id) : undefined,
        data: parsed.data,
        timestamp: ts ? Number(ts) : undefined,
        rawBody: asRawBody(rawBody),
        headers,
      });
    },
    async sign({ event, payload, id, timestamp }) {
      const body = JSON.stringify({ event, data: payload });
      const signature = await hmacHex(secret, body, "SHA-256");
      return {
        body,
        headers: {
          "content-type": "application/json",
          "x-mock-signature": signature,
          "x-mock-id": id ?? "evt_test_1",
          "x-mock-timestamp": String(timestamp ?? 1_700_000_000),
        },
      };
    },
  };
}

describe("memoryIdempotency", () => {
  it("stores keys and expires them after TTL", () => {
    vi.useFakeTimers();
    try {
      const store = memoryIdempotency({ defaultTtlSeconds: 60 });
      expect(store.has("k1")).toBe(false);

      store.set("k1");
      expect(store.has("k1")).toBe(true);

      vi.advanceTimersByTime(59_000);
      expect(store.has("k1")).toBe(true);

      vi.advanceTimersByTime(1_000);
      expect(store.has("k1")).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("evicts oldest entries when maxSize is exceeded", () => {
    const store = memoryIdempotency({ maxSize: 2, defaultTtlSeconds: 60 });
    store.set("a");
    store.set("b");
    expect(store.has("a")).toBe(true);
    expect(store.has("b")).toBe(true);

    store.set("c");
    expect(store.has("a")).toBe(false);
    expect(store.has("b")).toBe(true);
    expect(store.has("c")).toBe(true);
  });

  it("supports per-key TTL override and deletes keys when TTL <= 0", () => {
    vi.useFakeTimers();
    try {
      const store = memoryIdempotency({ defaultTtlSeconds: 60 });
      store.set("short", 5);
      store.set("long", 120);

      vi.advanceTimersByTime(5_000);
      expect(store.has("short")).toBe(false);
      expect(store.has("long")).toBe(true);

      store.set("long", 0);
      expect(store.has("long")).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("createWebhook", () => {
  it("infers exact template-literal keys and payload types", () => {
    const billing = createMockProvider<BillingEvents>("billing", "sec_billing");
    const git = createMockProvider<GitEvents>("git", "sec_git");

    const webhooks = createWebhook({
      providers: { billing, git },
    });

    type Keys = EventKey<typeof webhooks.providers>;
    expectTypeOf<"billing:invoice.paid">().toMatchTypeOf<Keys>();
    expectTypeOf<"billing:customer.deleted">().toMatchTypeOf<Keys>();
    expectTypeOf<"git:push">().toMatchTypeOf<Keys>();

    webhooks
      .on("billing:invoice.paid", (event) => {
        expectTypeOf(event.provider).toEqualTypeOf<"billing">();
        expectTypeOf(event.event).toEqualTypeOf<"invoice.paid">();
        expectTypeOf(event.data).toEqualTypeOf<{ invoiceId: string; amount: number }>();
      })
      .on("git:push", (event) => {
        expectTypeOf(event.provider).toEqualTypeOf<"git">();
        expectTypeOf(event.event).toEqualTypeOf<"push">();
        expectTypeOf(event.data).toEqualTypeOf<{ repo: string; commits: number }>();
      })
      .on("billing:*", (event) => {
        expectTypeOf(event.provider).toEqualTypeOf<"billing">();
      })
      .on("*", (event) => {
        expectTypeOf(event.provider).toEqualTypeOf<"billing" | "git">();
      });
  });

  it("verifies using explicit provider, URL last segment, or single-provider default", async () => {
    const billing = createMockProvider<BillingEvents>("billing", "sec_billing");
    const git = createMockProvider<GitEvents>("git", "sec_git");

    const single = createWebhook({ providers: { billing } });
    const reqSingle = await single.mock(
      "billing:invoice.paid",
      { invoiceId: "inv_1", amount: 2500 },
      { url: "https://example.com/custom/endpoint" },
    );
    const resSingle = await single.verify(reqSingle);
    expect(resSingle.ok).toBe(true);
    if (resSingle.ok) {
      expect(resSingle.value.provider).toBe("billing");
      expect(resSingle.value.key).toBe("billing:invoice.paid");
      expect(resSingle.value.data).toEqual({ invoiceId: "inv_1", amount: 2500 });
    }

    const multi = createWebhook({ providers: { billing, git } });
    const reqByUrl = await multi.mock("git:push", { repo: "org/app", commits: 3 });
    const resByUrl = await multi.verify(reqByUrl);
    expect(resByUrl.ok).toBe(true);
    if (resByUrl.ok) {
      expect(resByUrl.value.provider).toBe("git");
      expect(resByUrl.value.event).toBe("push");
    }

    const reqExplicit = await multi.mock(
      "billing:customer.deleted",
      { customerId: "cus_9" },
      { url: "https://example.com/generic" },
    );
    const resAmbiguous = await multi.verify(reqExplicit.clone());
    expect(resAmbiguous.ok).toBe(false);
    if (!resAmbiguous.ok) {
      expect(resAmbiguous.error.code).toBe("PROVIDER_NOT_FOUND");
    }

    const resExplicit = await multi.verify(reqExplicit, { provider: "billing" });
    expect(resExplicit.ok).toBe(true);
    if (resExplicit.ok) {
      expect(resExplicit.value.provider).toBe("billing");
    }
  });

  it("handles exact handlers, wildcard fallbacks, lifecycle hooks, and idempotency", async () => {
    const billing = createMockProvider<BillingEvents>("billing", "sec_billing");
    const calls: string[] = [];

    const webhooks = createWebhook({
      providers: { billing },
      idempotency: memoryIdempotency(),
      hooks: {
        beforeVerify({ provider }) {
          calls.push(`before:${provider}`);
        },
        afterEvent({ event, durationMs }) {
          calls.push(`after:${event.key}:${durationMs >= 0}`);
        },
        onUnhandled(event) {
          calls.push(`unhandled:${event.key}`);
        },
      },
    })
      .on("billing:invoice.paid", () => {
        calls.push("exact:1");
      })
      .on("billing:invoice.paid", () => {
        calls.push("exact:2");
      })
      .on("billing:*", () => {
        calls.push("wildcard:billing");
      });

    const paidReq = await webhooks.mock(
      "billing:invoice.paid",
      { invoiceId: "inv_1", amount: 100 },
      { id: "evt_dup_1" },
    );
    const res1 = await webhooks.handle(paidReq.clone());
    expect(res1.status).toBe(200);
    expect(await res1.json()).toEqual({ received: true });
    expect(calls).toEqual([
      "before:billing",
      "exact:1",
      "exact:2",
      "after:billing:invoice.paid:true",
    ]);

    // Duplicate delivery with same id returns 200 { received: true, duplicate: true }
    calls.length = 0;
    const res2 = await webhooks.handle(paidReq);
    expect(res2.status).toBe(200);
    expect(await res2.json()).toEqual({ received: true, duplicate: true });
    expect(calls).toEqual(["before:billing"]);

    // Unmatched exact event falls back to provider wildcard
    calls.length = 0;
    const deletedReq = await webhooks.mock(
      "billing:customer.deleted",
      { customerId: "cus_1" },
      { id: "evt_del_1" },
    );
    const res3 = await webhooks.handle(deletedReq);
    expect(res3.status).toBe(200);
    expect(calls).toEqual([
      "before:billing",
      "wildcard:billing",
      "after:billing:customer.deleted:true",
    ]);
  });

  it("calls onUnhandled when no exact or wildcard handler matches", async () => {
    const billing = createMockProvider<BillingEvents>("billing", "sec_billing");
    const onUnhandled = vi.fn(() => new Response("ignored", { status: 202 }));

    const webhooks = createWebhook({
      providers: { billing },
      hooks: { onUnhandled },
    });

    const req = await webhooks.mock("billing:invoice.paid", {
      invoiceId: "inv_1",
      amount: 100,
    });
    const res = await webhooks.handle(req);
    expect(res.status).toBe(202);
    expect(await res.text()).toBe("ignored");
    expect(onUnhandled).toHaveBeenCalledTimes(1);
  });

  it("maps RetryableError -> 500, NonRetryableError -> 400, verification errors -> 400/404", async () => {
    const billing = createMockProvider<BillingEvents>("billing", "sec_billing");
    const git = createMockProvider<GitEvents>("git", "sec_git");
    const seenErrors: unknown[] = [];

    const webhooks = createWebhook({
      providers: { billing, git },
      idempotency: memoryIdempotency(),
      hooks: {
        onError(error) {
          seenErrors.push(error);
        },
      },
    })
      .on("billing:invoice.paid", () => {
        throw new RetryableError("Database temporarily down");
      })
      .on("billing:customer.deleted", () => {
        throw new NonRetryableError("Malformed business state");
      });

    // RetryableError -> 500, and should NOT be marked in idempotency store
    const retryReq = await webhooks.mock(
      "billing:invoice.paid",
      { invoiceId: "inv_1", amount: 100 },
      { id: "evt_retry" },
    );
    const retryRes = await webhooks.handle(retryReq.clone());
    expect(retryRes.status).toBe(500);
    expect(await retryRes.json()).toEqual({
      error: "Database temporarily down",
      code: "RETRYABLE_ERROR",
    });

    // Re-sending the same failed delivery still hits handler (not swallowed as duplicate)
    const retryRes2 = await webhooks.handle(retryReq);
    expect(retryRes2.status).toBe(500);

    // NonRetryableError -> 400
    const nonRetryReq = await webhooks.mock(
      "billing:customer.deleted",
      { customerId: "cus_1" },
      { id: "evt_non_retry" },
    );
    const nonRetryRes = await webhooks.handle(nonRetryReq);
    expect(nonRetryRes.status).toBe(400);
    expect(await nonRetryRes.json()).toEqual({
      error: "Malformed business state",
      code: "NON_RETRYABLE_ERROR",
    });

    // Invalid signature -> 400
    const badSigReq = new Request("https://example.com/webhooks/billing", {
      method: "POST",
      headers: { "x-mock-signature": "bad" },
      body: "{}",
    });
    const badSigRes = await webhooks.handle(badSigReq);
    expect(badSigRes.status).toBe(400);
    expect(seenErrors.at(-1)).toBeInstanceOf(WebhookVerificationError);

    // Unknown provider -> 404
    const notFoundReq = new Request("https://example.com/webhooks/unknown", {
      method: "POST",
      body: "{}",
    });
    const notFoundRes = await webhooks.handle(notFoundReq);
    expect(notFoundRes.status).toBe(404);
  });

  it("supports detached handler() and throws when mock() provider lacks sign()", async () => {
    const unsignedProvider: WebhookProvider<GitEvents> = {
      name: "unsigned",
      async verify() {
        return err({
          code: "MISSING_SIGNATURE",
          message: "No signature.",
        });
      },
    };

    const billing = createMockProvider<BillingEvents>("billing", "sec_billing");
    const webhooks = createWebhook({
      providers: { billing, unsigned: unsignedProvider },
    }).on("billing:invoice.paid", () => new Response("handled", { status: 201 }));

    const POST = webhooks.handler();
    const req = await webhooks.mock("billing:invoice.paid", {
      invoiceId: "inv_7",
      amount: 700,
    });
    const res = await POST(req);
    expect(res.status).toBe(201);
    expect(await res.text()).toBe("handled");

    await expect(
      webhooks.mock("unsigned:push", { repo: "a/b", commits: 1 }),
    ).rejects.toBeInstanceOf(WebhookConfigError);
  });

  it("supports createSignedRequest and createTestWebhook helpers", async () => {
    const billing = createMockProvider<BillingEvents>("billing", "sec_billing");
    const req = await createSignedRequest(billing, "invoice.paid", {
      invoiceId: "inv_test",
      amount: 50,
    });
    expect(req.method).toBe("POST");
    expect(req.headers.get("x-mock-signature")).toBeTruthy();

    const received: Array<{ invoiceId: string; amount: number }> = [];
    const testWebhook = createTestWebhook({
      providers: { billing },
    }).on("billing:invoice.paid", (event) => {
      received.push(event.data);
    });

    const { response } = await testWebhook.send("billing:invoice.paid", {
      invoiceId: "inv_send",
      amount: 99,
    });
    expect(response.status).toBe(200);
    expect(received).toEqual([{ invoiceId: "inv_send", amount: 99 }]);
  });
});
