import {
  buildRequestUrl,
  createWebRequest,
  dispatchWebhook,
  isBodylessMethod,
  normalizeRawBody,
  readRawBody,
  toWebHeaders,
  writeWebResponse,
  type AdapterOptions,
  type NodeHeadersLike,
  type NodeResponseLike,
  type ReadableStreamLike,
  type WebhookLike,
} from "./node.js";

/**
 * Minimal structural Express request interface (zero dependency on `express`).
 */
export interface ExpressRequestLike {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly originalUrl?: string | undefined;
  readonly protocol?: string | undefined;
  readonly headers: NodeHeadersLike;
  /** Pre-captured raw body (e.g. from `express.json({ verify })`). */
  readonly rawBody?: Buffer | Uint8Array | string | undefined;
  readonly body?: unknown;
  on?: ReadableStreamLike["on"] | undefined;
  readonly readableEnded?: boolean | undefined;
  readonly complete?: boolean | undefined;
}

/**
 * Minimal structural Express response interface (zero dependency on `express`).
 */
export interface ExpressResponseLike extends NodeResponseLike {
  readonly headersSent?: boolean | undefined;
}

export type ExpressNextFunction = (err?: unknown) => void;

function isReadableStream(
  value: ExpressRequestLike,
): value is ExpressRequestLike & ReadableStreamLike {
  return typeof value.on === "function";
}

function isRawBodyCandidate(value: unknown): value is Buffer | Uint8Array | string {
  return (
    Buffer.isBuffer(value) ||
    value instanceof Uint8Array ||
    typeof value === "string"
  );
}

/**
 * Creates an Express route handler that works with or without `express.json()`.
 *
 * - If `req.rawBody` is present (Buffer, Uint8Array, or string), it is used directly.
 * - Otherwise, if the request stream has not yet been consumed, raw bytes are read safely.
 * - If middleware already parsed and consumed the body without setting `req.rawBody`,
 *   a descriptive error is raised (or forwarded to `next(err)`).
 */
export function expressAdapter(
  webhook: WebhookLike,
  options?: AdapterOptions,
): (
  req: ExpressRequestLike,
  res: ExpressResponseLike,
  next?: ExpressNextFunction,
) => Promise<void> {
  return async (
    req: ExpressRequestLike,
    res: ExpressResponseLike,
    next?: ExpressNextFunction,
  ): Promise<void> => {
    try {
      const method = req.method ?? "POST";
      const url = buildRequestUrl({
        url: req.originalUrl ?? req.url,
        protocol: req.protocol,
        headers: req.headers,
      });
      const headers = toWebHeaders(req.headers);

      let rawBody: Buffer | undefined;
      if (!isBodylessMethod(method)) {
        if (isRawBodyCandidate(req.rawBody)) {
          rawBody = normalizeRawBody(req.rawBody, options?.maxBodyBytes);
        } else if (
          isReadableStream(req) &&
          !req.readableEnded &&
          !req.complete
        ) {
          rawBody = await readRawBody(req, options?.maxBodyBytes);
        } else {
          throw new Error(
            "Unable to read raw webhook body in Express adapter. Mount this route before express.json(), or capture req.rawBody using express.json({ verify: (req, _res, buf) => { req.rawBody = buf; } }).",
          );
        }
      }

      const request = createWebRequest({ url, method, headers, rawBody });
      const response = await dispatchWebhook(webhook, request, options);
      await writeWebResponse(res, response);
    } catch (error) {
      if (typeof next === "function" && !res.headersSent) {
        next(error);
        return;
      }
      throw error;
    }
  };
}
