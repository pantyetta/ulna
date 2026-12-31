import { expect, type Page } from '@playwright/test';

export const PASSWORD = process.env.ULNA_ADMIN_PASSWORD ?? '';

export async function logIn(page: Page) {
	await page.goto('/');
	await page.getByLabel('ユーザー名').fill('test');
	await page.getByLabel('パスワード').fill(PASSWORD);
	await page.getByRole('button', { name: 'ログイン' }).click();
	await expect(page.getByRole('heading', { name: '認証対象' })).toBeVisible();
}
