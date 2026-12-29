import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

export default defineConfig({
  base: "./",
  plugins: [preact()],
  build: {
    outDir: "../hydra/web",
    emptyOutDir: true,
    target: "es2020",
    assetsInlineLimit: 4096,
  },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8448",
    },
  },
});
