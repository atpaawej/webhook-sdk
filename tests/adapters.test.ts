import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import {
  expressAdapter,
  fastifyAdapter,
  nodeAdapter,
  type ExpressRequestLike,
  type FastifyReplyLike,
  type FastifyRequestLike,
  type WebhookLike,
} from "../src/adapters/index.js";

function createMockIncomingMessage(input: {
  method?: string;
  url?: string;
  headers?: Record<string, string | string[] | undefined>;
  chunks?: readonly (Buffer | string)[];
}): IncomingMessage {
  const stream = Readable.from(input.chunks ?? []) as IncomingMessage & {
    method?: string;
    url?: string;
    headers: Record<string, string | string[] | undefined>;
    complete?: boolean;
  };
  stream.method = input.method ?? "POST";
  stream.url = input.url ?? "/webhooks/stripe";
  stream.headers = input.headers ?? {};
  stream.complete = false;
  return stream;
}

interface MockServerResponse {
  readonly res: ServerResponse;
  statusCode: number;
  readonly headers: Map<string, string | readonly string[]>;
  getBody(): Buffer;
  readonly ended: boolean;
}

function createMockServerResponse(): MockServerResponse {
  let body: Buffer = Buffer.alloc(0);
  let ended = false;
  const headers = new Map<string, string | readonly string[]>();

  const res = {
    statusCode: 200,
    headersSent: false,
    setHeader(name: string, value: string | readonly string[]) {
      headers.set(name.toLowerCase(), value);
      return res;
    },
    end(chunk?: unknown) {
      if (chunk !== undefined) {
        body = Buffer.isBuffer(chunk)
          ? chunk
          : typeof chunk === "string"
            ? Buffer.from(chunk, "utf8")
            : Buffer.from(chunk as Uint8Array);
      }
      ended = true;
      res.headersSent = true;
      return res;
    },
  };

  return {
    res: res as unknown as ServerResponse,
    get statusCode() {
      return res.statusCode;
    },
    headers,
    getBody: () => body,
    get ended() {
      return ended;
    },
  };
}

function createCapturingWebhook(
  responseFactory: () => Response = () =>
    new Response(JSON.stringify({ received: true }), {
      status: 202,
      headers: {
        "content-type": "application/json",
        "x-webhook-handled": "yes",
      },
    }),
) {
  let capturedRequest: Request | undefined;
  let capturedRawBytes: Buffer | undefined;
  let capturedOptions: { readonly provider?: string } | undefined;

  const handle = vi.fn(
    async (
      request: Request,
      options?: { readonly provider?: string },
    ): Promise<Response> => {
      capturedRequest = request;
      capturedRawBytes = Buffer.from(await request.arrayBuffer());
      capturedOptions = options;
      return responseFactory();
    },
  );

  const webhook: WebhookLike = { handle };

  return {
    webhook,
    handle,
    getRequest: () => capturedRequest,
    getRawBytes: () => capturedRawBytes,
    getOptions: () => capturedOptions,
  };
}

describe("nodeAdapter", () => {
  it("preserves exact raw bytes including whitespace and split UTF-8 characters", async () => {
    const rawText = '{\n  "event": "invoice.paid",\n  "emoji": "🚀🔥"\n}';
    const exactBytes = Buffer.from(rawText, "utf8");
    // Split directly inside a 4-byte UTF-8 sequence to ensure byte fidelity.
    const splitAt = exactBytes.indexOf(Buffer.from("🚀", "utf8")) + 2;
    const chunk1 = exactBytes.subarray(0, splitAt);
    const chunk2 = exactBytes.subarray(splitAt);

    const req = createMockIncomingMessage({
      method: "POST",
      url: "/webhooks/stripe?source=live",
      headers: {
        host: "api.example.com",
        "x-forwarded-proto": "https",
        "content-type": "application/json",
        "stripe-signature": "t=123,v1=abc",
        "x-multi": ["one", "two"],
      },
      chunks: [chunk1, chunk2],
    });
    const mockRes = createMockServerResponse();
    const { webhook, getRequest, getRawBytes, getOptions } =
      createCapturingWebhook();

    await nodeAdapter(webhook, { provider: "stripe" })(req, mockRes.res);

    expect(getRawBytes()?.equals(exactBytes)).toBe(true);
    expect(getRawBytes()?.toString("utf8")).toBe(rawText);

    const webReq = getRequest();
    expect(webReq).toBeDefined();
    expect(webReq?.url).toBe(
      "https://api.example.com/webhooks/stripe?source=live",
    );
    expect(webReq?.method).toBe("POST");
    expect(webReq?.headers.get("stripe-signature")).toBe("t=123,v1=abc");
    expect(webReq?.headers.get("x-multi")).toBe("one, two");
    expect(getOptions()).toEqual({ provider: "stripe" });

    expect(mockRes.statusCode).toBe(202);
    expect(mockRes.headers.get("content-type")).toBe("application/json");
    expect(mockRes.headers.get("x-webhook-handled")).toBe("yes");
    expect(JSON.parse(mockRes.getBody().toString("utf8"))).toEqual({
      received: true,
    });
    expect(mockRes.ended).toBe(true);
  });

  it("omits options argument when provider is not specified", async () => {
    const req = createMockIncomingMessage({
      headers: { host: "localhost:3000" },
      chunks: [Buffer.from("{}")],
    });
    const mockRes = createMockServerResponse();
    const { webhook, handle } = createCapturingWebhook();

    await nodeAdapter(webhook)(req, mockRes.res);

    expect(handle).toHaveBeenCalledTimes(1);
    expect(handle.mock.calls[0]?.length).toBe(1);
  });

  it("forwards multiple set-cookie headers and handles empty 204 responses", async () => {
    const req = createMockIncomingMessage({
      method: "GET",
      url: "/webhooks/health",
      headers: { host: "example.com" },
    });
    const mockRes = createMockServerResponse();
    const { webhook, getRawBytes } = createCapturingWebhook(() => {
      const headers = new Headers();
      headers.append("set-cookie", "a=1; Path=/");
      headers.append("set-cookie", "b=2; Path=/");
      return new Response(null, { status: 204, headers });
    });

    await nodeAdapter(webhook)(req, mockRes.res);

    expect(getRawBytes()?.byteLength).toBe(0);
    expect(mockRes.statusCode).toBe(204);
    expect(mockRes.headers.get("set-cookie")).toEqual([
      "a=1; Path=/",
      "b=2; Path=/",
    ]);
    expect(mockRes.getBody().byteLength).toBe(0);
    expect(mockRes.ended).toBe(true);
  });

  it("rejects when body exceeds maxBodyBytes", async () => {
    const req = createMockIncomingMessage({
      chunks: [Buffer.from("1234567890")],
    });
    const mockRes = createMockServerResponse();
    const { webhook } = createCapturingWebhook();

    await expect(
      nodeAdapter(webhook, { maxBodyBytes: 5 })(req, mockRes.res),
    ).rejects.toThrow(/exceeded maximum allowed size of 5 bytes/);
  });
});

describe("expressAdapter", () => {
  it("reads the raw stream when express.json() is not mounted", async () => {
    const raw = '{"id": "evt_1",   "spacing": true}';
    const req = createMockIncomingMessage({
      method: "POST",
      url: "/stripe",
      headers: {
        host: "hooks.example.com",
        "x-hub-signature-256": "sha256=deadbeef",
      },
      chunks: [raw],
    }) as ExpressRequestLike & { originalUrl?: string };
    req.originalUrl = "/api/webhooks/stripe";

    const mockRes = createMockServerResponse();
    const { webhook, getRawBytes, getRequest } = createCapturingWebhook();

    await expressAdapter(webhook, { provider: "github" })(req, mockRes.res);

    expect(getRawBytes()?.toString("utf8")).toBe(raw);
    expect(getRequest()?.url).toBe(
      "http://hooks.example.com/api/webhooks/stripe",
    );
    expect(getRequest()?.headers.get("x-hub-signature-256")).toBe(
      "sha256=deadbeef",
    );
    expect(mockRes.statusCode).toBe(202);
  });

  it("uses req.rawBody Buffer directly when already captured", async () => {
    const rawBuffer = Buffer.from('{  "raw": true  }', "utf8");
    const req: ExpressRequestLike = {
      method: "POST",
      url: "/webhooks/stripe",
      protocol: "https",
      headers: {
        host: "app.example.com",
        "content-type": "application/json",
      },
      rawBody: rawBuffer,
      body: { raw: true },
      readableEnded: true,
    };
    const mockRes = createMockServerResponse();
    const { webhook, getRawBytes, getRequest } = createCapturingWebhook();

    await expressAdapter(webhook)(req, mockRes.res);

    expect(getRawBytes()?.equals(rawBuffer)).toBe(true);
    expect(getRequest()?.url).toBe("https://app.example.com/webhooks/stripe");
    expect(mockRes.statusCode).toBe(202);
  });

  it("uses req.rawBody string when provided as string", async () => {
    const rawString = '{"hello":"world"}';
    const req: ExpressRequestLike = {
      method: "POST",
      url: "/webhooks/resend",
      headers: { host: "app.example.com" },
      rawBody: rawString,
      readableEnded: true,
    };
    const mockRes = createMockServerResponse();
    const { webhook, getRawBytes } = createCapturingWebhook();

    await expressAdapter(webhook)(req, mockRes.res);

    expect(getRawBytes()?.toString("utf8")).toBe(rawString);
  });

  it("forwards a descriptive error to next() when body stream was already consumed", async () => {
    const req: ExpressRequestLike = {
      method: "POST",
      url: "/webhooks/stripe",
      headers: { host: "app.example.com" },
      body: { parsed: true },
      readableEnded: true,
    };
    const mockRes = createMockServerResponse();
    const { webhook } = createCapturingWebhook();
    const next = vi.fn();

    await expressAdapter(webhook)(req, mockRes.res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(next.mock.calls[0]?.[0]).toBeInstanceOf(Error);
    expect((next.mock.calls[0]?.[0] as Error).message).toMatch(/rawBody/);
  });
});

describe("fastifyAdapter", () => {
  function createMockReply() {
    let statusCode = 200;
    const headers = new Map<string, string | readonly string[]>();
    let payload: unknown;

    const reply: FastifyReplyLike = {
      code(code) {
        statusCode = code;
        return reply;
      },
      header(name, value) {
        headers.set(name.toLowerCase(), value);
        return reply;
      },
      send(body) {
        payload = body;
        return reply;
      },
    };

    return {
      reply,
      get statusCode() {
        return statusCode;
      },
      headers,
      get payload() {
        return payload;
      },
    };
  }

  it("supports raw Buffer in request.body", async () => {
    const rawBuffer = Buffer.from('{ "event": "push" }', "utf8");
    const request: FastifyRequestLike = {
      method: "POST",
      url: "/webhooks/github",
      protocol: "https",
      headers: {
        host: "fastify.example.com",
        "x-github-event": "push",
      },
      body: rawBuffer,
    };
    const mockReply = createMockReply();
    const { webhook, getRawBytes, getRequest, getOptions } =
      createCapturingWebhook();

    await fastifyAdapter(webhook, { provider: "github" })(
      request,
      mockReply.reply,
    );

    expect(getRawBytes()?.equals(rawBuffer)).toBe(true);
    expect(getRequest()?.url).toBe("https://fastify.example.com/webhooks/github");
    expect(getOptions()).toEqual({ provider: "github" });
    expect(mockReply.statusCode).toBe(202);
    expect(mockReply.headers.get("content-type")).toBe("application/json");
    expect(Buffer.isBuffer(mockReply.payload)).toBe(true);
    expect(
      JSON.parse((mockReply.payload as Buffer).toString("utf8")),
    ).toEqual({ received: true });
  });

  it("prefers request.rawBody over request.body when both exist", async () => {
    const rawBody = Buffer.from('{"exact":true}', "utf8");
    const request: FastifyRequestLike = {
      method: "POST",
      url: "/webhooks/stripe",
      headers: { host: "fastify.example.com" },
      rawBody,
      body: Buffer.from('{"different":true}', "utf8"),
    };
    const mockReply = createMockReply();
    const { webhook, getRawBytes } = createCapturingWebhook();

    await fastifyAdapter(webhook)(request, mockReply.reply);

    expect(getRawBytes()?.equals(rawBody)).toBe(true);
  });

  it("falls back to reading request.raw stream when unconsumed", async () => {
    const raw = '{"streamed": true}';
    const request: FastifyRequestLike = {
      method: "POST",
      url: "/webhooks/linear",
      headers: { host: "fastify.example.com" },
      raw: createMockIncomingMessage({
        headers: { host: "fastify.example.com" },
        chunks: [raw],
      }),
    };
    const mockReply = createMockReply();
    const { webhook, getRawBytes } = createCapturingWebhook(() =>
      new Response(null, { status: 204 }),
    );

    await fastifyAdapter(webhook)(request, mockReply.reply);

    expect(getRawBytes()?.toString("utf8")).toBe(raw);
    expect(mockReply.statusCode).toBe(204);
    expect(mockReply.payload).toBeUndefined();
  });

  it("throws a descriptive error when body is already parsed without rawBody", async () => {
    const request: FastifyRequestLike = {
      method: "POST",
      url: "/webhooks/stripe",
      headers: { host: "fastify.example.com" },
      body: { already: "parsed" },
    };
    const mockReply = createMockReply();
    const { webhook } = createCapturingWebhook();

    await expect(
      fastifyAdapter(webhook)(request, mockReply.reply),
    ).rejects.toThrow(/addContentTypeParser/);
  });
});
