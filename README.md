<img src="assets/icon.svg" width="64" height="64" alt="@atpaawej/webhook-sdk logo">

# @atpaawej/webhook-sdk

[![npm version](https://img.shields.io/npm/v/@atpaawej/webhook-sdk?color=0A0A0B)](https://www.npmjs.com/package/@atpaawej/webhook-sdk)
[![CI](https://github.com/atpaawej/webhook-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/atpaawej/webhook-sdk/actions/workflows/ci.yml)
[![license](https://img.shields.io/github/license/atpaawej/webhook-sdk)](LICENSE)

Zero-dependency, TypeScript-first, Web Standards webhook SDK for verifying, routing, testing, and sending webhooks.

## Highlights

- **Zero runtime dependencies** — built on Web Standards (`Request`, `Response`, `Headers`, Web Crypto API).
- **Exact raw-body fidelity** — preserves exact bytes for reliable HMAC/signature verification across Node, Express, Fastify, Next.js, and Hono.
- **Total TypeScript DX** — `const` type parameters, template-literal event keys (`"stripe:invoice.paid"`), nominal branded types (`WebhookSecret`, `WebhookId`, `WebhookSignature`, `RawBody`), discriminated union `Result<T, E>`, and `Prettify<T>` hovers.
- **Standard Schema v1** — validate payloads with Zod (v3.24+/v4), Valibot, ArkType, or any conforming schema with zero dependency lock-in.
- **Secret rotation** — pass a single secret or an ordered array of secrets for zero-downtime key rotation.
- **Testing & outbound** — built-in mock request signing and outbound webhook delivery helpers.

## Install

```bash
pnpm add @atpaawej/webhook-sdk
# or
npm install @atpaawej/webhook-sdk
# or
bun add @atpaawej/webhook-sdk
```

Requires Node.js `>= 20` (or any Web Standards runtime such as Cloudflare Workers, Deno, or Bun).

## Quickstart

```ts
import { createWebhook } from "@atpaawej/webhook-sdk";
import { github, stripe } from "@atpaawej/webhook-sdk/providers";

export const webhooks = createWebhook({
  providers: {
    stripe: stripe({ secret: process.env.STRIPE_WEBHOOK_SECRET! }),
    github: github({ secret: process.env.GITHUB_WEBHOOK_SECRET! }),
  },
});

webhooks
  .on("stripe:invoice.paid", async (event) => {
    // event.provider === "stripe"
    // event.key === "stripe:invoice.paid"
    // event.data is typed from the provider or your Standard Schema map
    console.log("Paid invoice:", event.id, event.data);
  })
  .on("github:push", async (event) => {
    console.log("Push received:", event.id, event.data);
  });
```

## Providers

Import providers from `@atpaawej/webhook-sdk/providers`. Every provider implements the minimal `WebhookProvider` contract (`verify` + optional `sign`) and accepts either a single secret or an ordered list for rotation:

```ts
stripe({
  secret: [process.env.STRIPE_SECRET_NEW!, process.env.STRIPE_SECRET_OLD!],
});
```

To add a custom provider, implement the `WebhookProvider` interface from `@atpaawej/webhook-sdk` returning `ok(verified)` or `err(failure)` from `verify()`.

## Standard Schema Validation

Because `@atpaawej/webhook-sdk` targets the zero-dependency [Standard Schema v1](https://github.com/standard-schema/standard-schema) interface, you can plug in Zod, Valibot, or ArkType directly:

```ts
import { z } from "zod";
import { createWebhook } from "@atpaawej/webhook-sdk";
import { stripe } from "@atpaawej/webhook-sdk/providers";

const webhooks = createWebhook({
  providers: {
    stripe: stripe({
      secret: process.env.STRIPE_WEBHOOK_SECRET!,
      schemas: {
        "invoice.paid": z.object({
          id: z.string(),
          amount_paid: z.number(),
        }),
      },
    }),
  },
});

webhooks.on("stripe:invoice.paid", ({ data }) => {
  // data is inferred as { id: string; amount_paid: number }
  console.log(data.id, data.amount_paid);
});
```

## Mounting in Frameworks

### Node.js (`node:http`)

```ts
import { createServer } from "node:http";
import { nodeAdapter } from "@atpaawej/webhook-sdk/adapters";

const server = createServer(
  nodeAdapter(webhooks, { provider: "stripe" }),
);

server.listen(3000);
```

### Express

Works whether or not `express.json()` is mounted. If `req.rawBody` is already populated (`Buffer`, `Uint8Array`, or `string`), it is used directly; otherwise the raw stream is read safely:

```ts
import express from "express";
import { expressAdapter } from "@atpaawej/webhook-sdk/adapters";

const app = express();

// Option 1: Mount before express.json()
app.post("/webhooks/stripe", expressAdapter(webhooks, { provider: "stripe" }));

// Option 2: Or capture req.rawBody in express.json()
app.use(
  express.json({
    verify: (req, _res, buf) => {
      (req as { rawBody?: Buffer }).rawBody = buf;
    },
  }),
);
```

### Fastify

Supports `request.rawBody` (`Buffer`/`Uint8Array`/`string`), raw `Buffer`/`string` `request.body` (via `addContentTypeParser`), or an unconsumed `request.raw` stream:

```ts
import Fastify from "fastify";
import { fastifyAdapter } from "@atpaawej/webhook-sdk/adapters";

const app = Fastify();

app.addContentTypeParser(
  "application/json",
  { parseAs: "buffer" },
  (_req, body, done) => done(null, body),
);

app.post("/webhooks/stripe", fastifyAdapter(webhooks, { provider: "stripe" }));
```

### Next.js (App Router)

```ts
// app/api/webhooks/stripe/route.ts
import { webhooks } from "@/lib/webhooks";

export async function POST(request: Request): Promise<Response> {
  return webhooks.handle(request, { provider: "stripe" });
}
```

### Hono

```ts
import { Hono } from "hono";
import { webhooks } from "./webhooks";

const app = new Hono();

app.post("/webhooks/stripe", (c) =>
  webhooks.handle(c.req.raw, { provider: "stripe" }),
);
```

## Outbound Webhooks (`createSender`)

Use `@atpaawej/webhook-sdk/send` to sign and deliver outbound webhooks with Web Standards `fetch` and `crypto`:

```ts
import { createSender } from "@atpaawej/webhook-sdk/send";

const sender = createSender({
  secret: process.env.OUTBOUND_WEBHOOK_SECRET!,
});

await sender.send("https://customer.example.com/webhooks", {
  event: "invoice.paid",
  payload: { id: "in_123", amount: 2500 },
});
```

## Testing Helpers

Use `@atpaawej/webhook-sdk/testing` (or `webhooks.mock()`) to generate validly signed `Request` objects for unit and integration tests without hitting external APIs:

```ts
const request = await webhooks.mock("stripe:invoice.paid", {
  id: "in_123",
  amount_paid: 2500,
});

const response = await webhooks.handle(request);
```

## Idempotency

Prevent duplicate processing of retried webhook deliveries by supplying an `IdempotencyStore` implementation (Redis, Postgres, KV, or in-memory):

```ts
import type { IdempotencyStore } from "@atpaawej/webhook-sdk";

const seen = new Set<string>();

const memoryStore: IdempotencyStore = {
  has: (key) => seen.has(key),
  set: (key) => {
    seen.add(key);
  },
};
```

Pass the store to `createWebhook({ providers, idempotency: memoryStore })` so deliveries with a previously seen delivery ID are skipped safely.

## TypeScript DX

- **Branded primitives**: `WebhookSecret`, `WebhookId`, `WebhookSignature`, and `RawBody` prevent accidentally swapping plain strings.
- **Explicit results**: `Result<T, E>` discriminated unions (`ok()` / `err()`) keep verification flows exception-free.
- **Template-literal routing**: `EventKey<TProviders>` infers exact `"provider:event"` keys and resolves payload types automatically in `.on()`.
- **Clean hovers**: `Prettify<T>` flattens intersection types in IDE tooltips.

## Development

```bash
pnpm typecheck
pnpm test
pnpm build
pnpm check
```

## License

MIT

## Releasing

Pushing a version tag matching `v*` triggers `.github/workflows/release.yml`, which runs `pnpm check`, publishes to npm with provenance, and creates the GitHub Release:

```bash
npm version patch # or minor / major
git push origin main --follow-tags
```

Make sure `NPM_TOKEN` (a granular access token with **Read and write** and **Bypass 2FA** enabled) is set in the repository's GitHub Actions secrets.
