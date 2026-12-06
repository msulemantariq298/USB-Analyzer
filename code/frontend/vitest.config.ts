import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Test-only config: kept separate from vite.config.ts so production build settings
// (outDir into the Python package) are untouched.
export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/test/setup.ts"],
    restoreMocks: true,
  },
});
