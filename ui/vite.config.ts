import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

const proxy = { '^/(api/|auth/|healthz$|readyz$)': { target: 'http://127.0.0.1:8080', ws: true } };
export default defineConfig({ plugins: [tailwindcss(), sveltekit()], server: { proxy }, preview: { proxy } });
