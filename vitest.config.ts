import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    // Source uses NodeNext-style `./x.js` specifiers that point at `.ts` files.
    alias: [{ find: /^(\.{1,2}\/.*)\.js$/, replacement: "$1.ts" }],
  },
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
  },
});
