import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  reporter: "list",
  timeout: 300_000,
  use: { baseURL: "http://localhost:3000", browserName: "chromium", headless: true },
  workers: 1,
});
