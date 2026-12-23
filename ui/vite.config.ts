import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The "server" part of the catalogs is only used by the Go code.
const withoutServerTexts = {
  name: "i18n-without-server-texts",
  enforce: "pre" as const,
  transform(code: string, id: string) {
    if (!/[\\/]i18n[\\/][\w-]+\.json$/.test(id)) return null;
    const { server: _, ...rest } = JSON.parse(code);
    return { code: JSON.stringify(rest), map: null };
  },
};

// Built assets are embedded into the Go binary via internal/webui (embed.FS).
export default defineConfig({
  plugins: [withoutServerTexts, react()],
  base: "/",
  build: {
    outDir: "../internal/webui/dist",
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
  },
  server: {
    port: 5173,
    // The translation catalogs live in /i18n, shared with the Go server.
    fs: { allow: [".."] },
    proxy: {
      "/api": { target: "https://127.0.0.1:8484", secure: false, changeOrigin: true },
    },
  },
});
