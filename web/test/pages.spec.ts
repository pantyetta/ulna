import { expect, type Page, test } from '@playwright/test';
import { logIn, PASSWORD } from './common.ts';

const remove = async (page: Page) => {
	await page.getByRole('button', { name: '削除する' }).click();
	const dialog = page.getByRole('dialog');
	await expect(dialog.getByRole('button', { name: 'やめる' })).toBeFocused();
	await dialog.getByRole('button', { name: 'やめる' }).click();
	await expect(dialog).toBeHidden();
	await page.getByRole('button', { name: '削除する' }).click();
	await dialog.getByRole('button', { name: '削除する' }).click();
	await expect(page.getByRole('status')).toHaveText('削除しました。');
};

const api = (page: Page, path: string) => page.request.get(path);

// Anything the policy blocks or the browser complains about is a fault.
test.beforeEach(({ page }) => {
	page.on('pageerror', (problem) => expect.soft(problem).toBeUndefined());
	page.on('console', (message) => {
		if (/Content Security Policy|Refused/.test(message.text())) {
			expect.soft(message.text()).toBe('');
		}
	});
});

test('nothing without the right name and password', async ({ page }) => {
	await page.goto('/clients');
	await expect(page).toHaveURL(/\/login$/);
	await page.getByLabel('名前').fill('test');
	await page.getByLabel('パスワード').fill('typed by mistake');
	await page.getByRole('button', { name: 'ログイン' }).click();
	await expect(page.getByRole('alert')).toContainText('名前かパスワードが違います');
	await page.goto('/users');
	await expect(page).toHaveURL(/\/login$/);
});

test('a login that ended leads back to the start', async ({ page }) => {
	await logIn(page);
	await page.context().clearCookies();
	await page.getByRole('link', { name: '端末' }).click();
	await expect(page.getByText('ログインが切れました')).toBeVisible();
});

test('a login that ended while filling in a form', async ({ page }) => {
	await logIn(page);
	await page.goto('/users/name/many-002');
	await page.getByLabel('VLAN').fill('5');
	await page.context().clearCookies();
	await page.getByRole('button', { name: '変更する' }).click();
	await expect(page.getByText('ログインが切れました')).toBeVisible();
});

test('logging out', async ({ page }) => {
	await logIn(page);
	await page.reload();
	await expect(page).toHaveURL(/\/users/);
	await page.getByRole('button', { name: 'ログアウト' }).click();
	await expect(page).toHaveURL(/\/login$/);
	expect((await api(page, '/api/me')).status()).toBe(401);
});

test('nothing secret is left in the browser', async ({ page }) => {
	await logIn(page);
	const seen = await page.evaluate(() => [document.cookie, localStorage.length, sessionStorage]);
	expect(JSON.stringify(seen)).not.toContain('ulna');
	expect(PASSWORD).not.toBe('');
});

for (const name of ['alice', 'new', '山田 太郎', 'a/b?c#d%2e&e', '<b>x</b>']) {
	test(`a user called ${name}`, async ({ page }) => {
		await logIn(page);
		await page.getByRole('link', { name: '追加' }).click();
		// The list has a field for a name, too.
		await expect(page.getByRole('heading', { name: 'ユーザーの追加' })).toBeVisible();
		await page.getByLabel('名前').fill(name);
		await page.getByLabel('パスワード', { exact: true }).fill(' wonder land ');
		await page.getByLabel('VLAN').fill('10');
		await page.getByRole('button', { name: '追加する' }).click();
		await expect(page.getByRole('status')).toHaveText('追加しました。');
		await expect(page.getByRole('heading', { name, exact: true })).toBeVisible();
		await expect(page.getByLabel('VLAN')).toHaveValue('10');

		const path = `/api/users/${encodeURIComponent(name)}`;
		expect(await (await api(page, path)).json()).toEqual({ name, storage: 'argon2', vlan: 10 });

		await page.getByLabel('VLAN').fill('');
		await page.getByLabel('パスワード', { exact: true }).fill('another one');
		await page.getByLabel('保存の形').selectOption('NTハッシュ');
		await page.getByRole('button', { name: '変更する' }).click();
		await expect(page.getByRole('status')).toHaveText('変更しました。');
		await expect(page.getByLabel('パスワード', { exact: true })).toHaveValue('');
		expect(await (await api(page, path)).json()).toEqual({ name, storage: 'nt_hash', vlan: null });

		await page.reload();
		await remove(page);
		expect((await api(page, path)).status()).toBe(404);
	});
}

test('what ulna-api refuses is explained, and the input stays', async ({ page }) => {
	await logIn(page);
	await page.goto('/users/new');
	for (const [name, problem] of [
		['many-001', '同じ名前のもの'],
		['..', '使えない値'],
	] as const) {
		await page.getByLabel('名前').fill(name);
		await page.getByLabel('パスワード', { exact: true }).fill('password');
		await page.getByRole('button', { name: '追加する' }).click();
		await expect(page.getByRole('alert')).toContainText(problem);
		await expect(page.getByLabel('名前')).toHaveValue(name);
	}
	await page.goto('/users/name/many-001');
	await page.getByLabel('保存の形').selectOption('Argon2');
	await page.getByRole('button', { name: '変更する' }).click();
	await expect(page.getByRole('alert')).toContainText('パスワードも要ります');
	await page.goto('/users/name/nobody');
	await expect(page.getByText('見つかりません')).toBeVisible();
	await expect(page.getByRole('navigation')).toBeVisible();
});

test('a long list comes in parts, and names can be looked up', async ({ page }) => {
	await logIn(page);
	await expect(page.getByRole('row')).toHaveCount(101);
	await page.getByRole('link', { name: '次へ' }).click();
	await expect(page.getByRole('row')).toHaveCount(51);
	await expect(page.getByRole('link', { name: '次へ' })).toHaveCount(0);
	await page.getByRole('link', { name: '最初へ' }).click();
	await expect(page.getByRole('row')).toHaveCount(101);
	await page.getByLabel('名前').fill('many-140');
	await page.getByRole('button', { name: '開く' }).click();
	await expect(page.getByRole('heading', { name: 'many-140' })).toBeVisible();
});

test('a device', async ({ page }) => {
	await logIn(page);
	await page.goto('/devices/new');
	await page.getByLabel('MACアドレス').fill('0011.22AA.BBCC');
	await page.getByRole('button', { name: '追加する' }).click();
	await expect(page.getByRole('heading', { name: '00:11:22:aa:bb:cc' })).toBeVisible();
	await page.getByLabel('VLAN').fill('30');
	await page.getByRole('button', { name: '変更する' }).click();
	await expect(page.getByRole('status')).toHaveText('変更しました。');
	await page.getByRole('link', { name: '端末' }).click();
	await expect(page.getByRole('row', { name: '00:11:22:aa:bb:cc 30' })).toBeVisible();
	await page.getByRole('link', { name: '00:11:22:aa:bb:cc' }).click();
	await remove(page);
});

test('a NAS with a shared secret', async ({ page }) => {
	await logIn(page);
	await page.goto('/clients/new');
	await page.getByLabel('名前').fill('switch-1');
	await page.getByLabel('アドレス').fill('192.0.2.10');
	await page.getByRole('button', { name: '安全なものを作る' }).click();
	await expect(page.getByLabel('共有シークレット')).toHaveValue(/^[\w-]{32}$/);
	await page.getByRole('button', { name: '追加する' }).click();
	await expect(page.getByRole('status')).toHaveText('追加しました。');
	await expect(page.getByLabel('共有シークレット')).toHaveValue('');
	await expect(page.getByLabel('Message-Authenticator')).toBeChecked();
	await page.getByLabel('MAC認証を許す').check();
	await page.getByRole('button', { name: '変更する' }).click();
	await expect(page.getByRole('status')).toHaveText('変更しました。');
	expect(await (await api(page, '/api/clients/switch-1')).json()).toEqual({
		name: 'switch-1',
		address: '192.0.2.10/32',
		mac_authentication: true,
		status_server: true,
		require_message_authenticator: true,
	});
	await remove(page);
});

test('a NAS with a certificate', async ({ page }) => {
	await logIn(page);
	await page.goto('/radsec-clients/new');
	await page.getByLabel('名前', { exact: false }).first().fill('ap-1');
	await page.getByLabel('証明書の名前').fill('AP-1.example.com');
	await page.getByRole('button', { name: '追加する' }).click();
	await expect(page.getByLabel('証明書の名前')).toHaveValue('ap-1.example.com');
	await page.getByLabel('アドレス').fill('192.0.2.0/24');
	await page.getByRole('button', { name: '変更する' }).click();
	await expect(page.getByRole('status')).toHaveText('変更しました。');
	await page.getByLabel('アドレス').fill('');
	await page.getByRole('button', { name: '変更する' }).click();
	await expect(page.getByLabel('アドレス')).toHaveValue('');
	expect((await (await api(page, '/api/radsec-clients/ap-1')).json()).address).toBeNull();
	await remove(page);
});

test('connections', async ({ page }) => {
	await logIn(page);
	await page.getByRole('link', { name: '接続' }).click();
	await expect(page.getByRole('row')).toHaveCount(4);
	await expect(page.getByRole('button', { name: '削除する' })).toHaveCount(0);
	await page.getByLabel('ユーザー').fill('carol');
	await page.getByLabel('状態').selectOption('接続中');
	await page.getByRole('button', { name: '絞る' }).click();
	await expect(page).toHaveURL(/user=carol.*active=true/);
	await expect(page.getByRole('row')).toHaveCount(2);
	await page.goto('/connections?user=carol');
	await expect(page.getByRole('row', { name: /2時間0分.*1\.5 MB.*25\.0 MB/ })).toBeVisible();
	await remove(page);
	await expect(page.getByRole('row')).toHaveCount(2);
	await page.goto('/connections?user=nobody');
	await expect(page.getByText('当てはまる接続はありません')).toBeVisible();
});

test('who did what', async ({ page }) => {
	await logIn(page);
	await page.goto('/users/new');
	await page.getByLabel('名前').fill('many-001');
	await page.getByLabel('パスワード').fill('wonder land');
	await page.getByRole('button', { name: '追加する' }).click();
	await expect(page.getByRole('alert')).toBeVisible();
	await page.goto('/connections?mac=02:00:00:00:00:02');
	await page.getByRole('link', { name: '操作の記録' }).click();
	const rows = page.getByRole('row');
	await expect(rows.nth(1)).toContainText('表示');
	await expect(rows.nth(1)).toContainText('02:00:00:00:00:02');
	await expect(rows.nth(2)).toContainText('many-001');
	await expect(rows.nth(2)).toContainText('できなかった(already_exists)');
	await expect(rows.nth(2)).toContainText('パスワード');
	await page.getByLabel('管理者').fill('nobody');
	await page.getByRole('button', { name: '絞る' }).click();
	await expect(page.getByText('当てはまる操作はありません')).toBeVisible();
});
