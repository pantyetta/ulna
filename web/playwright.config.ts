import { defineConfig } from '@playwright/test';

export default defineConfig({
	testDir: 'test',
	testMatch: '*.spec.ts',
	// They share one database.
	workers: 1,
	reporter: 'list',
	use: { baseURL: process.env.ULNA_ADMIN_URL, locale: 'ja-JP', screenshot: 'only-on-failure' },
});
