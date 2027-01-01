import {
  buildRequestUrl,
  createWebRequest,
  dispatchWebhook,
  isBodylessMethod,
  normalizeRawBody,
  readRawBody,
  readResponseHeaders,
  toWebHeaders,
  type AdapterOptions,
  type NodeHeadersLike,
  type ReadableStreamLike,
  type WebhookLike,
} from "./node.js";

/**
 * Minimal structural Fastify request interface (zero dependency on `fastify`).
 */
export interface FastifyRequestLike {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly protocol?: string | undefined;
  readonly headers: NodeHeadersLike;
  /** Pre-captured raw body (e.g. from a custom plugin or hook). */
  readonly rawBody?: Buffer | Uint8Array | string | undefined;
  /** Parsed or raw body provided by Fastify's content-type parser. */
  readonly body?: unknown;
  /** Underlying Node request stream, when available. */
  readonly raw?: (Partial<ReadableStreamLike> & {
    readonly method?: string | undefined;
    readonly url?: string | undefined;
    readonly headers?: NodeHeadersLike | undefined;
  }) | undefined;
}

/**
 * Minimal structural Fastify reply interface (zero dependency on `fastify`).
 */
export interface FastifyReplyLike {
  code(statusCode: number): FastifyReplyLike;
  header(name: string, value: string | readonly string[]): FastifyReplyLike;
  send(payload?: unknown): unknown;
}

function isRawBodyCandidate(value: unknown): value is Buffer | Uint8Array | string {
  return (
    Buffer.isBuffer(value) ||
    value instanceof Uint8Array ||
    typeof value === "string"
  );
}

function isReadableRaw(
  raw: FastifyRequestLike["raw"],
): raw is ReadableStreamLike & {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers?: NodeHeadersLike | undefined;
} {
  return raw !== undefined && typeof raw.on === "function";
}

/**
 * Creates a Fastify route handler for a `createWebhook()` instance.
 *
 * Resolution order for raw payload bytes:
 * 1. `request.rawBody` (`Buffer`, `Uint8Array`, or `string`)
 * 2. `request.body` when it is a `Buffer`, `Uint8Array`, or `string` (e.g. `{ parseAs: "buffer" }`)
 * 3. `request.raw` stream if it has not yet been consumed
 */
export function fastifyAdapter(
  webhook: WebhookLike,
  options?: AdapterOptions,
): (request: FastifyRequestLike, reply: FastifyReplyLike) => Promise<unknown> {
  return async (
    request: FastifyRequestLike,
    reply: FastifyReplyLike,
  ): Promise<unknown> => {
    const method = request.method ?? request.raw?.method ?? "POST";
    const mergedHeaders = request.headers ?? request.raw?.headers ?? {};
    const url = buildRequestUrl({
      url: request.url ?? request.raw?.url,
      protocol: request.protocol,
      headers: mergedHeaders,
    });
    const headers = toWebHeaders(mergedHeaders);

    let rawBody: Buffer | undefined;
    if (!isBodylessMethod(method)) {
      if (isRawBodyCandidate(request.rawBody)) {
        rawBody = normalizeRawBody(request.rawBody, options?.maxBodyBytes);
      } else if (isRawBodyCandidate(request.body)) {
        rawBody = normalizeRawBody(request.body, options?.maxBodyBytes);
      } else if (
        isReadableRaw(request.raw) &&
        !request.raw.readableEnded &&
        !request.raw.complete
      ) {
        rawBody = await readRawBody(request.raw, options?.maxBodyBytes);
      } else {
        throw new Error(
          'Unable to read raw webhook body in Fastify adapter. Register a raw buffer parser with fastify.addContentTypeParser("application/json", { parseAs: "buffer" }, (_req, body, done) => done(null, body)) or populate request.rawBody.',
        );
      }
    }

    const webRequest = createWebRequest({ url, method, headers, rawBody });
    const response = await dispatchWebhook(webhook, webRequest, options);

    reply.code(response.status);
    for (const [key, value] of readResponseHeaders(response)) {
      reply.header(key, value);
    }

    const body = Buffer.from(await response.arrayBuffer());
    return body.byteLength > 0 ? reply.send(body) : reply.send();
  };
}
