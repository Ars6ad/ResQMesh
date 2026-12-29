import { defineConfig, loadEnv, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

function devHmrCspPlugin(): Plugin {
  return {
    name: "resqmesh-dev-hmr-csp",
    apply: "serve",
    transformIndexHtml(html) {
      // Allow Vite dev HMR WebSocket in serve mode ONLY; production build stays strict.
      return html.replace(
        "connect-src 'self' https:;",
        "connect-src 'self' https: ws://localhost:5173 ws://127.0.0.1:5173;",
      );
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const proxyTarget = env.VITE_API_PROXY_TARGET || "http://127.0.0.1:8000";

  return {
    plugins: [react(), devHmrCspPlugin()],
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
        // Optional proxy to local Control-Room Python Daemon (keys off browser).
        "/daemon": {
          target: env.VITE_DAEMON_PROXY_TARGET || "http://127.0.0.1:8090",
          changeOrigin: false,
        },
      },
    },
  };
});
