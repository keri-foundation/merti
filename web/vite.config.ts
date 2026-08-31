import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The prototype is two processes: this dev server, and `merti serve --fake` on 8080. The proxy
// keeps the browser on one origin so nothing here needs CORS — a deployment serves the built
// assets from the falcon process instead, which is why there is no Node in production.
export default defineConfig({
  server: {
    proxy: {
      '/v1': 'http://127.0.0.1:8080',
      '/dev': 'http://127.0.0.1:8080',
    },
  },
  plugins: [react()],
})
