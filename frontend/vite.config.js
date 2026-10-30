import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// The desktop shell embeds dist/, so assets must be relative and the build
// must not depend on a dev server.
export default defineConfig({
  plugins: [vue()],
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1200,
  },
})
