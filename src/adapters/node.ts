import type { IncomingMessage, ServerResponse } from "node:http";

/**
 * Minimal structural interface satisfied by `createWebhook()`.
 * Keeps adapters decoupled from `src/webhook.ts`.
 */
export interface WebhookLike {
  handle(
    request: Request,
    options?: { readonly provider?: string },
  ): Promise<Response>;
}

/**
 * Shared options accepted by framework adapters.
 */
export interface AdapterOptions {
  /** Override the provider key passed to `webhook.handle()`. */
  readonly provider?: string | undefined;
  /** Optional maximum request body size in bytes. */
  readonly maxBodyBytes?: number | undefined;
}

/**
 * Structural representation of Node-style HTTP headers.
 */
export type NodeHeadersLike = Readonly<
  Record<string, string | readonly string[] | undefined>
>;

/**
 * Minimal structural stream interface for reading raw request bytes.
 */
export interface ReadableStreamLike {
  on(event: "data", listener: (chunk: Buffer | Uint8Array | string) => void): unknown;
  on(event: "end", listener: () => void): unknown;
  on(event: "error", listener: (err: unknown) => void): unknown;
  readonly readableEnded?: boolean | undefined;
  readonly complete?: boolean | undefined;
}

/**
 * Minimal structural interface for a Node `http.ServerResponse`-like object.
 */
export interface NodeResponseLike {
  statusCode: number;
  setHeader(name: string, value: string | readonly string[]): unknown;
  end(chunk?: unknown): unknown;
}

/**
 * Converts Node-style incoming headers into a Web Standards `Headers` instance.
 */
export function toWebHeaders(nodeHeaders: NodeHeadersLike): Headers {
  const headers = new Headers();

  for (const [key, value] of Object.entries(nodeHeaders)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else if (typeof value === "string") {
      headers.set(key, value);
    }
  }

  return headers;
}

/**
 * Extracts the first non-empty string value from a header entry.
 */
function firstHeaderValue(
  value: string | readonly string[] | undefined,
): string | undefined {
  if (typeof value === "string") {
    const first = value.split(",")[0]?.trim();
    return first && first.length > 0 ? first : undefined;
  }
  if (Array.isArray(value)) {
    const first = value[0]?.split(",")[0]?.trim();
    return first && first.length > 0 ? first : undefined;
  }
  return undefined;
}

/**
 * Reconstructs a full URL string from a Node/Express/Fastify request.
 */
export function buildRequestUrl(input: {
  readonly url?: string | undefined;
  readonly protocol?: string | undefined;
  readonly headers: NodeHeadersLike;
}): string {
  const rawUrl = input.url ?? "/";
  if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
    return rawUrl;
  }

  const forwardedProto = firstHeaderValue(input.headers["x-forwarded-proto"]);
  const protocol = forwardedProto ?? input.protocol ?? "http";
  const host =
    firstHeaderValue(input.headers["x-forwarded-host"]) ??
    firstHeaderValue(input.headers["host"]) ??
    "localhost";
  const path = rawUrl.startsWith("/") ? rawUrl : `/${rawUrl}`;

  return `${protocol}://${host}${path}`;
}

/**
 * Reads exact raw bytes from a Node readable stream without decoding or parsing.
 */
export function readRawBody(
  stream: ReadableStreamLike,
  maxBodyBytes?: number,
): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (error: unknown): void => {
      if (settled) return;
      settled = true;
      reject(error);
    };

    stream.on("data", (chunk) => {
      if (settled) return;
      const buffer = Buffer.isBuffer(chunk)
        ? chunk
        : typeof chunk === "string"
          ? Buffer.from(chunk, "utf8")
          : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);

      totalBytes += buffer.byteLength;
      if (maxBodyBytes !== undefined && totalBytes > maxBodyBytes) {
        fail(
          new Error(
            `Webhook request body exceeded maximum allowed size of ${maxBodyBytes} bytes.`,
          ),
        );
        return;
      }

      chunks.push(buffer);
    });

    stream.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, totalBytes));
    });

    stream.on("error", (error) => {
      fail(error);
    });
  });
}

/**
 * Normalizes a pre-buffered raw body (`Buffer`, `Uint8Array`, or `string`) to a `Buffer`.
 */
export function normalizeRawBody(
  value: Buffer | Uint8Array | string,
  maxBodyBytes?: number,
): Buffer {
  const buffer = Buffer.isBuffer(value)
    ? value
    : typeof value === "string"
      ? Buffer.from(value, "utf8")
      : Buffer.from(value.buffer, value.byteOffset, value.byteLength);

  if (maxBodyBytes !== undefined && buffer.byteLength > maxBodyBytes) {
    throw new Error(
      `Webhook request body exceeded maximum allowed size of ${maxBodyBytes} bytes.`,
    );
  }

  return buffer;
}

/**
 * Checks whether an HTTP method is allowed to carry a request body in Fetch `Request`.
 */
export function isBodylessMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD";
}

/**
 * Dispatches a constructed Web Standards `Request` through a `WebhookLike`.
 */
export function dispatchWebhook(
  webhook: WebhookLike,
  request: Request,
  options?: AdapterOptions,
): Promise<Response> {
  if (options?.provider !== undefined) {
    return webhook.handle(request, { provider: options.provider });
  }
  return webhook.handle(request);
}

/**
 * Builds a Web Standards `Request` while preserving exact raw bytes.
 */
export function createWebRequest(input: {
  readonly url: string;
  readonly method: string;
  readonly headers: Headers;
  readonly rawBody?: Buffer | undefined;
}): Request {
  const init: RequestInit = {
    method: input.method,
    headers: input.headers,
  };

  if (input.rawBody !== undefined && !isBodylessMethod(input.method)) {
    init.body = new Uint8Array(input.rawBody);
  }

  return new Request(input.url, init);
}

/**
 * Extracts all headers from a Web `Response`, preserving multiple `set-cookie` entries.
 */
export function readResponseHeaders(
  response: Response,
): ReadonlyArray<readonly [string, string | readonly string[]]> {
  const entries: Array<readonly [string, string | readonly string[]]> = [];
  const getSetCookie = (
    response.headers as Headers & { getSetCookie?: () => string[] }
  ).getSetCookie;
  const setCookies =
    typeof getSetCookie === "function" ? getSetCookie.call(response.headers) : [];

  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === "set-cookie" && setCookies.length > 0) {
      return;
    }
    entries.push([key, value]);
  });

  if (setCookies.length > 0) {
    entries.push(["set-cookie", setCookies]);
  }

  return entries;
}

/**
 * Writes a Web Standards `Response` onto a Node `http.ServerResponse`-like object.
 */
export async function writeWebResponse(
  res: NodeResponseLike,
  response: Response,
): Promise<void> {
  res.statusCode = response.status;

  for (const [key, value] of readResponseHeaders(response)) {
    res.setHeader(key, value);
  }

  const body = Buffer.from(await response.arrayBuffer());
  if (body.byteLength > 0) {
    res.end(body);
  } else {
    res.end();
  }
}

/**
 * Creates a Node.js `http.IncomingMessage` / `http.ServerResponse` handler
 * for a `createWebhook()` instance. Preserves exact raw request bytes.
 */
export function nodeAdapter(
  webhook: WebhookLike,
  options?: AdapterOptions,
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = req.method ?? "POST";
    const url = buildRequestUrl({
      url: req.url,
      headers: req.headers,
    });
    const headers = toWebHeaders(req.headers);
    const rawBody = isBodylessMethod(method)
      ? undefined
      : await readRawBody(req, options?.maxBodyBytes);

    const request = createWebRequest({ url, method, headers, rawBody });
    const response = await dispatchWebhook(webhook, request, options);
    await writeWebResponse(res, response);
  };
}
