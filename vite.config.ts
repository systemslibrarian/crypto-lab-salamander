import { defineConfig } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

// Project pages subpath. Read the real repo name; do not guess.
export default defineConfig({
  base: '/crypto-lab-salamander/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'salamander-python-kit.zip', prefix: 'salamander-python-kit' }),
  ],
  build: {
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
  server: { host: true, port: 4668 },
  preview: { port: 4668 },
  test: {
    globals: true,
    environment: 'node',
    include: ['src/**/*.test.ts'],
    exclude: ['e2e/**', 'node_modules/**', 'dist/**'],
  },
})
