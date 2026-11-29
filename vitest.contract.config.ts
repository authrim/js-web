import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "jsdom",
    environmentOptions: { jsdom: { url: "https://app.example.com/" } },
    include: ["__tests__/contracts/**/*.test.ts"],
    testTimeout: 15000,
  },
});
