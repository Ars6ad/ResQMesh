import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const proxyTarget = env.VITE_API_PROXY_TARGET || "http://127.0.0.1:8000";

  return {
    plugins: [react()],
    worker: {
      format: "es",
    },
    server: {
      port: 5173,
      strictPort: true,
      proxy: {
        // Keeps SameSite=Strict HttpOnly session cookie same-origin during local dev.
        "/api": {
          target: proxyTarget,
          changeOrigin: false,
        },
      },
    },
  };
});
