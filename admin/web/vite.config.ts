import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [
		sveltekit({
			// One page for all paths: there is no server that could render others.
			adapter: adapter({ fallback: 'index.html' }),
			csp: {
				directives: {
					'default-src': ['none'],
					'script-src': ['self'],
					// The hash is of what hides the element with which SvelteKit tells screen
					// readers about a new page.
					'style-src': [
						'self',
						'unsafe-hashes',
						'sha256-S8qMpvofolR8Mpjy4kQvEm7m1q8clzU4dfDH0AmvZjo=',
					],
					'img-src': ['self'],
					'connect-src': ['self'],
					'form-action': ['none'],
					'base-uri': ['none'],
				},
			},
		}),
	],
	// Of what gets into the pages.
	build: { license: { fileName: 'licenses.md' } },
	// Its public_url has to be the address of these pages: http://localhost:5173
	server: { proxy: { '/api': process.env.ULNA_ADMIN_URL ?? 'http://127.0.0.1:3000' } },
});
