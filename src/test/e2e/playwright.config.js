import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  timeout: 60_000,
  workers: 1,
  use: {
    baseURL: process.env.E2E_JENKINS_URL || "http://localhost:8080/jenkins/",
    // CHROME_PATH: a system Chrome where the browsers downloaded by Playwright do not run (e.g. NixOS)
    launchOptions: process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {},
    trace: "retain-on-failure",
  },
});
