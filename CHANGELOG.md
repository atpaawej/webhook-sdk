# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased (Draft)

> Note: This repository is private until `v0.1.0` is published.

### Added

- Core Web Standards types, branded primitives (`WebhookSecret`, `WebhookId`, `WebhookSignature`, `RawBody`), `Result<T, E>` helpers, and Standard Schema v1 support in `src/types.ts`.
- Framework adapters with zero runtime dependencies in `src/adapters/`:
  - `nodeAdapter` for Node.js `http.IncomingMessage` / `http.ServerResponse` with exact raw-body byte preservation and optional `maxBodyBytes` limit.
  - `expressAdapter` with structural typing supporting both `req.rawBody` (`Buffer` / `Uint8Array` / `string`) and unparsed streams when `express.json()` is not mounted.
  - `fastifyAdapter` with structural typing supporting `request.rawBody`, raw `Buffer`/`string` `request.body`, and unconsumed `request.raw` streams.
- Adapter unit tests covering raw-body byte preservation, multi-byte UTF-8 chunk splitting, header forwarding, multi-value `set-cookie`, Express `req.rawBody`, Fastify `Buffer` body, and consumed-stream error paths.
- Initial `README.md` covering installation, quickstart, providers, Standard Schema validation, framework mounting (Node, Express, Fastify, Next.js, Hono), outbound `createSender`, testing helpers, idempotency, and TypeScript DX highlights.
