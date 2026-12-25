import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Required by @anomaorg/arm-bindings: it locates its .wasm relative to
  // import.meta.url, which Vite dev pre-bundling would break (SDK README).
  optimizeDeps: { exclude: ['@anomaorg/arm-bindings'] },
})
