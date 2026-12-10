import { defineConfig } from "vite";

export default defineConfig({
  build: {
    outDir: "dist",
    // Keep dist/.gitkeep in place: //go:embed all:frontend/dist needs the
    // directory to exist even on a clean checkout without a frontend build.
    emptyOutDir: false,
    chunkSizeWarningLimit: 1500,
  },
});
