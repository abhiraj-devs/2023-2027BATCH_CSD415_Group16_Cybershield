import { defineConfig } from "vite";
import path from "path";

export default defineConfig({
  root: path.resolve(__dirname, "public"),
  publicDir: false,
  build: {
    outDir: path.resolve(__dirname, "dist"),
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      input: {
        background: path.resolve(__dirname, "src/background/index.ts"),
        handshake: path.resolve(__dirname, "src/content/handshake.ts"),
        blocked: path.resolve(__dirname, "src/pages/blocked.ts"),
        scanning: path.resolve(__dirname, "src/pages/scanning.ts"),
        popup: path.resolve(__dirname, "src/pages/popup.ts"),
        options: path.resolve(__dirname, "src/pages/options.ts"),
      },
      output: {
        entryFileNames: "[name].js",
        format: "iife",
      },
    },
  },
});
