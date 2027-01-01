import { describe, expect, it } from "vitest";
import { base64ToBytes, bytesToBase64, hmacBase64 } from "../src/crypto.js";
import { createSender, signStandardWebhook } from "../src/send.js";

describe("createSender", () => {
  it("signs outbound requests using Standard Webhooks headers and whsec_ decoding", async () => {
    const rawKey = new TextEncoder().encode("super-secret-signing-key-32bytes");
    const whsecSecret = `whsec_${bytesToBase64(rawKey)}`;
    const captured: { url: string; init: RequestInit }[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      captured.push({ url: String(input), init: init ?? {} });
      return new Response("ok", { status: 200 });
    };

    const sender = createSender({
      secret: whsecSecret,
      fetch: mockFetch,
    });

    const payload = { type: "invoice.paid", data: { id: "inv_123" } };
    const result = await sender.send("https://hooks.example.com/in", payload, {
      id: "msg_fixed_1",
      timestamp: 1_700_000_000,
    });

    expect(result.ok).toBe(true);
    expect(result.status).toBe(200);
    expect(result.attempts).toBe(1);
    expect(result.id).toBe("msg_fixed_1");
    expect(captured).toHaveLength(1);

    const headers = new Headers(captured[0]!.init.headers);
    const body = String(captured[0]!.init.body);
    expect(headers.get("webhook-id")).toBe("msg_fixed_1");
    expect(headers.get("webhook-timestamp")).toBe("1700000000");
    expect(headers.get("content-type")).toBe("application/json");

    const expectedDigest = await hmacBase64(
      base64ToBytes(whsecSecret.slice("whsec_".length)),
      `msg_fixed_1.1700000000.${body}`,
      "SHA-256",
    );
    expect(headers.get("webhook-signature")).toBe(`v1,${expectedDigest}`);
  });

  it("supports secret rotation by emitting space-separated v1 signatures", async () => {
    const secretA = `whsec_${bytesToBase64(new TextEncoder().encode("old-secret-key-bytes"))}`;
    const secretB = `whsec_${bytesToBase64(new TextEncoder().encode("new-secret-key-bytes"))}`;
    const body = JSON.stringify({ hello: "world" });

    const signed = await signStandardWebhook({
      secret: [secretA, secretB],
      body,
      id: "msg_rot",
      timestamp: 1_700_000_123,
    });

    const parts = signed.signature.split(" ");
    expect(parts).toHaveLength(2);
    expect(parts[0]).toMatch(/^v1,/);
    expect(parts[1]).toMatch(/^v1,/);

    const expectedA = await hmacBase64(
      base64ToBytes(secretA.slice(6)),
      `msg_rot.1700000123.${body}`,
      "SHA-256",
    );
    const expectedB = await hmacBase64(
      base64ToBytes(secretB.slice(6)),
      `msg_rot.1700000123.${body}`,
      "SHA-256",
    );
    expect(parts[0]).toBe(`v1,${expectedA}`);
    expect(parts[1]).toBe(`v1,${expectedB}`);
  });

  it("retries on 5xx responses and succeeds when a later attempt returns 2xx", async () => {
    let calls = 0;
    const mockFetch: typeof fetch = async () => {
      calls++;
      if (calls < 3) {
        return new Response("temporary error", { status: 503 });
      }
      return new Response("ok", { status: 202 });
    };

    const sender = createSender({
      secret: "plain-secret",
      retries: 3,
      retryDelayMs: 1,
      jitter: false,
      fetch: mockFetch,
    });

    const result = await sender.send("https://hooks.example.com/in", { ok: true });
    expect(result.ok).toBe(true);
    expect(result.status).toBe(202);
    expect(result.attempts).toBe(3);
    expect(calls).toBe(3);
  });

  it("does not retry on 4xx client errors", async () => {
    let calls = 0;
    const mockFetch: typeof fetch = async () => {
      calls++;
      return new Response("bad request", { status: 400 });
    };

    const sender = createSender({
      secret: "plain-secret",
      retries: 3,
      retryDelayMs: 1,
      jitter: false,
      fetch: mockFetch,
    });

    const result = await sender.send("https://hooks.example.com/in", { ok: false });
    expect(result.ok).toBe(false);
    expect(result.status).toBe(400);
    expect(result.attempts).toBe(1);
    expect(calls).toBe(1);
  });

  it("aborts timed-out requests using AbortSignal.timeout and retries", async () => {
    let calls = 0;
    const mockFetch: typeof fetch = (_input, init) => {
      calls++;
      return new Promise((_resolve, reject) => {
        const signal = init?.signal;
        if (!signal) {
          reject(new Error("Expected AbortSignal"));
          return;
        }
        if (signal.aborted) {
          reject(signal.reason);
          return;
        }
        signal.addEventListener("abort", () => {
          reject(signal.reason ?? new Error("aborted"));
        });
      });
    };

    const sender = createSender({
      secret: "plain-secret",
      retries: 1,
      retryDelayMs: 10,
      jitter: false,
      timeoutMs: 30,
      fetch: mockFetch,
    });

    const result = await sender.send("https://hooks.example.com/slow", { slow: true });

    expect(result.ok).toBe(false);
    expect(result.status).toBe(0);
    expect(result.attempts).toBe(2);
    expect(calls).toBe(2);
    expect(result.error).toBeDefined();
  });
});
