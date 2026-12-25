import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      { test: { name: "unit", include: ["tests/unit/**/*.test.ts"] } },
      {
        test: {
          name: "integration",
          include: ["tests/integration/**/*.test.ts"],
          // Builds dist/cli.js, so these tests run what users run.
          globalSetup: "tests/integration/build.ts",
          setupFiles: "tests/integration/home.ts",
          // These spawn real child processes.
          testTimeout: 15_000,
        },
      },
    ],
  },
});
