import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The daemon embeds exactly index.html, app.js and app.css (see src/api/ui.rs), so output names are fixed.
export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  build: {
    outDir: "../ui",
    emptyOutDir: true,
    cssCodeSplit: false,
    modulePreload: false,
    rollupOptions: {
      output: {
        entryFileNames: "app.js",
        chunkFileNames: "app.js",
        assetFileNames: "app[extname]",
        codeSplitting: false,
      },
    },
  },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:9090",
      "/traffic": { target: "ws://127.0.0.1:9090", ws: true },
      "/logs": { target: "ws://127.0.0.1:9090", ws: true },
    },
  },
});
