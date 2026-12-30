import { readFileSync } from 'node:fs';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';
import { parse } from 'yaml';

const proxy = { '^/(api/|auth/|healthz$|readyz$)': { target: 'http://127.0.0.1:8080', ws: true } };
const openapi = parse(readFileSync(new URL('../api/openapi.yaml', import.meta.url), 'utf8')) as { info?: { version?: string } };
const version = process.env.VITE_LATTICEVE_VERSION ?? process.env.LATTICEVE_VERSION ?? openapi.info?.version ?? 'dev';

export default defineConfig({
  plugins: [
    tailwindcss(),
    sveltekit({
      preprocess: vitePreprocess(),
      adapter: adapter(),
      router: { type: 'hash' },
      alias: { $lib: 'src/lib' }
    })
  ],
  define: { __LATTICEVE_VERSION__: JSON.stringify(version) },
  server: { proxy },
  preview: { proxy }
});
