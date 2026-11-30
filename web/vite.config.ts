import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

/**
 * Vite 配置。
 *
 * 关键点：开发期把 /api 与 /health 代理到本地 Go 服务（默认 127.0.0.1:8080）。
 *
 * 这样做的原因：
 *   - 前端始终使用相对路径调用 API，避免在代码里写死后端地址；
 *   - 生产构建产物由 Go 服务托管时，相对路径同样正确；
 *   - 不需要引入 CORS 配置，也不需要把 Server 搬进 Kubernetes。
 *
 * 可通过环境变量 KUBEGUARD_API_TARGET 覆盖代理目标。
 */
const apiTarget = process.env.KUBEGUARD_API_TARGET ?? 'http://127.0.0.1:8080'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: apiTarget,
        // Preserve the browser's loopback Host so the local-demo Agent can
        // verify that Origin and Host describe the same origin.
        changeOrigin: false,
      },
      '/health': {
        target: apiTarget,
        changeOrigin: true,
      },
    },
  },
})
