import { defineConfig } from "tsup";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    "providers/index": "src/providers/index.ts",
    "adapters/index": "src/adapters/index.ts",
    testing: "src/testing.ts",
    send: "src/send.ts",
    crypto: "src/crypto.ts",
  },
  format: ["esm"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "es2022",
  treeshake: true,
  splitting: true,
});
