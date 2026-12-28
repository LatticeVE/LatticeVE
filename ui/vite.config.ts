import { readFileSync } from 'node:fs';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';
import { parse } from 'yaml';

const proxy = { '^/(api/|auth/|healthz$|readyz$)': { target: 'http://127.0.0.1:8080', ws: true } };
const openapi = parse(readFileSync(new URL('../api/openapi.yaml', import.meta.url), 'utf8')) as { info?: { version?: string } };
const version = process.env.VITE_LATTICEVE_VERSION ?? process.env.LATTICEVE_VERSION ?? openapi.info?.version ?? 'dev';

export default defineConfig({
  plugins: [tailwindcss(), sveltekit()],
  define: { __LATTICEVE_VERSION__: JSON.stringify(version) },
  server: { proxy },
  preview: { proxy }
});
