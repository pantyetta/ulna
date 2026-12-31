import { expect, type Page, test } from '@playwright/test';
import { logIn, PASSWORD } from './common.ts';

const remove = async (page: Page) => {
	await page.getByRole('button', { name: '削除' }).click();
	// On top of the popup that shows what it is about.
	const dialog = page.getByRole('dialog', { name: 'を削除しますか?' });
	await expect(dialog.getByRole('button', { name: 'キャンセル' })).toBeFocused();
	await dialog.getByRole('button', { name: 'キャンセル' }).click();
	await expect(dialog).toBeHidden();
	await page.getByRole('button', { name: '削除' }).click();
	await dialog.getByRole('button', { name: '削除' }).click();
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
	await page.goto('/nas/radius');
	await expect(page).toHaveURL(/\/login$/);
	await page.getByLabel('ユーザー名', { exact: true }).fill('test');
	await page.getByLabel('パスワード').fill('typed by mistake');
	await page.getByRole('button', { name: 'ログイン' }).click();
	await expect(page.getByRole('alert')).toContainText(
		'ユーザー名またはパスワードが正しくありません',
	);
	await page.goto('/supplicants/users');
	await expect(page).toHaveURL(/\/login$/);
});

test('a login that ended leads back to the start', async ({ page }) => {
	await logIn(page);
	await page.context().clearCookies();
	await page.getByRole('link', { name: '端末' }).click();
	await expect(page.getByText('ログインの有効期限が切れました')).toBeVisible();
});

test('a login that ended while filling in a form', async ({ page }) => {
	await logIn(page);
	await page.goto('/supplicants/users/name/many-002');
	await page.getByLabel('VLAN').fill('5');
	await page.context().clearCookies();
	await page.getByRole('button', { name: '変更' }).click();
	await expect(page.getByText('ログインの有効期限が切れました')).toBeVisible();
});

test('logging out', async ({ page }) => {
	await logIn(page);
	await page.reload();
	await expect(page).toHaveURL(/\/supplicants\/users/);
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
		await page.getByLabel('ユーザー名', { exact: true }).fill(name);
		await page.getByLabel('パスワード', { exact: true }).fill(' wonder land ');
		await page.getByLabel('VLAN').fill('10');
		await page.getByRole('button', { name: '追加' }).click();
		await expect(page.getByRole('status')).toHaveText('追加しました。');
		await expect(page.getByRole('dialog')).toHaveCount(0);
		await page.goto(`/supplicants/users/name/${encodeURIComponent(name)}`);
		await expect(
			page.getByRole('heading', { name: `${name} ユーザー`, exact: true }),
		).toBeVisible();
		await expect(page.getByLabel('VLAN')).toHaveValue('10');

		const path = `/api/users/${encodeURIComponent(name)}`;
		expect(await (await api(page, path)).json()).toEqual({ name, storage: 'argon2', vlan: 10 });

		await page.getByLabel('VLAN').fill('');
		await page.getByLabel('パスワード', { exact: true }).fill('another one');
		await page.getByLabel('保存形式').selectOption('NTハッシュ');
		await page.getByRole('button', { name: '変更' }).click();
		await expect(page.getByRole('status')).toHaveText('変更しました。');
		expect(await (await api(page, path)).json()).toEqual({ name, storage: 'nt_hash', vlan: null });

		await page.goto(`/supplicants/users/name/${encodeURIComponent(name)}`);
		await expect(page.getByLabel('パスワード', { exact: true })).toHaveValue('');
		await page.reload();
		await remove(page);
		expect((await api(page, path)).status()).toBe(404);
	});
}

test('what ulna-api refuses is explained, and the input stays', async ({ page }) => {
	await logIn(page);
	await page.goto('/supplicants/users/new');
	for (const [name, problem] of [
		['many-001', '同じ名前の登録'],
		['..', '使用できない値'],
	] as const) {
		await page.getByLabel('ユーザー名', { exact: true }).fill(name);
		await page.getByLabel('パスワード', { exact: true }).fill('password');
		await page.getByRole('button', { name: '追加' }).click();
		await expect(page.getByRole('alert')).toContainText(problem);
		await expect(page.getByLabel('ユーザー名', { exact: true })).toHaveValue(name);
	}
	await page.goto('/supplicants/users/name/many-001');
	await page.getByLabel('保存形式').selectOption('Argon2');
	await page.getByRole('button', { name: '変更' }).click();
	await expect(page.getByRole('alert')).toContainText('パスワードの再入力が必要です');
	await page.goto('/supplicants/users/name/nobody');
	await expect(page.getByText('見つかりません')).toBeVisible();
	await expect(page.getByRole('navigation')).toBeVisible();
});

test('a long list comes in parts, and names can be looked up', async ({ page }) => {
	await logIn(page);
	await expect(page.getByRole('row')).toHaveCount(101);
	await page.getByRole('link', { name: '次へ' }).click();
	await expect(page.getByRole('row')).toHaveCount(51);
	await expect(page.getByRole('link', { name: '次へ' })).toHaveCount(0);
	await page.getByRole('link', { name: '先頭へ' }).click();
	await expect(page.getByRole('row')).toHaveCount(101);
	await page.getByRole('link', { name: '次へ' }).click();
	const search = page.getByRole('searchbox');
	await search.pressSequentially('ANY-14', { delay: 60 });
	await expect(page.getByRole('row')).toHaveCount(11);
	await expect(page).toHaveURL(/\/supplicants\/users\?search=ANY-14$/);
	await expect(search).toBeFocused();
	await expect(search).toHaveValue('ANY-14');
	await page.reload();
	await expect(page.getByRole('row')).toHaveCount(11);
	await search.fill('ny-1');
	await expect(page.getByRole('row')).toHaveCount(52);
	await search.fill('<nobody>');
	await expect(page.getByText('「<nobody>」に該当する項目はありません')).toBeVisible();
	await search.fill('many-140');
	await page.getByRole('link', { name: 'many-140' }).click();
	await expect(page.getByRole('heading', { name: 'many-140' })).toBeVisible();
	await page.goBack();
	await expect(search).toHaveValue('many-140');
	await page.getByRole('link', { name: 'ユーザー' }).click();
	await expect(search).toHaveValue('');
	await expect(page.getByRole('row')).toHaveCount(101);
});

test('typing while the next part is still on its way', async ({ page }) => {
	await logIn(page);
	await page.route(/\/api\/users\?.*after=/, async (route) => {
		await new Promise((resolve) => setTimeout(resolve, 150));
		await route.continue();
	});
	await page.getByRole('link', { name: '次へ' }).click();
	await page.getByRole('searchbox').pressSequentially('any-14', { delay: 60 });
	await expect(page.getByRole('row')).toHaveCount(11);
	await expect(page.getByRole('searchbox')).toHaveValue('any-14');
});

test('leaving while a search is about to begin', async ({ page }) => {
	await logIn(page);
	await page.getByRole('searchbox').fill('many-1');
	await page.getByRole('link', { name: '端末' }).click();
	await page.waitForTimeout(400);
	await expect(page).toHaveURL(/\/supplicants\/devices$/);
	await expect(page.getByRole('searchbox')).toHaveValue('');
});

test('popups leave the list below as it was', async ({ page }) => {
	await logIn(page);
	await page.getByRole('searchbox').fill('many-1');
	await expect(page.getByRole('row')).toHaveCount(52);
	const list = page.url();
	const popup = page.getByRole('dialog');
	const link = page.getByRole('link', { name: 'many-140' });
	const scrolled = () => page.evaluate(() => scrollY);

	await link.scrollIntoViewIfNeeded();
	const before = await scrolled();
	expect(before).toBeGreaterThan(0);
	await link.click();
	await expect(popup.getByRole('heading', { name: 'many-140' })).toBeVisible();
	await expect(page).toHaveTitle('many-140 - ulna');
	await expect(popup.getByRole('heading', { name: 'many-140' })).toBeFocused();
	expect(await scrolled()).toBe(before);
	await page.keyboard.press('Escape');
	await expect(popup).toHaveCount(0);
	await expect(page).toHaveURL(list);
	await expect(page).toHaveTitle('ユーザー - ulna');
	await expect(link).toBeFocused();
	expect(await scrolled()).toBe(before);

	await page.getByRole('link', { name: '追加' }).click();
	await expect(popup.getByLabel('ユーザー名', { exact: true })).toBeFocused();
	await page.reload();
	await expect(popup.getByRole('heading', { name: 'ユーザーの追加' })).toBeVisible();
	await popup.getByRole('button', { name: 'キャンセル' }).click();
	await expect(popup).toHaveCount(0);
	await expect(page).toHaveURL(list);

	await link.click();
	await expect(popup).toBeVisible();
	await page.goBack();
	await expect(popup).toHaveCount(0);
	await expect(page).toHaveURL(list);

	await link.click();
	await page.getByLabel('VLAN').fill('7');
	await popup.getByRole('button', { name: '変更' }).click();
	await expect(page.getByRole('status')).toHaveText('変更しました。');
	await expect(popup).toHaveCount(0);
	await expect(page.getByRole('row')).toHaveCount(52);
	await expect(page.getByRole('row', { name: /many-140 .* 7 / })).toBeVisible();
	await page.goBack();
	await expect(popup).toHaveCount(0);
});

test('what must be filled in is marked, and nothing else', async ({ page }) => {
	await logIn(page);
	for (const [path, marked] of [
		['/supplicants/users/new', ['ユーザー名', 'パスワード']],
		['/supplicants/users/name/many-001', []],
		['/supplicants/devices/new', ['MACアドレス']],
		['/nas/radius/new', ['名称', 'アドレス', '共有シークレット']],
		['/nas/radsec/new', ['名称', '証明書名']],
		['/password', ['現在のパスワード', '新しいパスワード', '新しいパスワード(確認)']],
	] as const) {
		await page.goto(path);
		await expect(page.getByRole('button', { name: /^(追加|変更)$/ })).toBeVisible();
		const rows = page.locator('.row').filter({ has: page.getByText('*', { exact: true }) });
		await expect(rows.locator('label')).toHaveText([...marked]);
		await expect(page.locator('.row [required]')).toHaveCount(marked.length);
		const legend = page.getByText('* は必須項目です。').filter({ visible: true });
		await expect(legend).toHaveCount(marked.length ? 1 : 0);
		const heights = await page
			.locator('.row > :first-child:has(label)')
			.evaluateAll((all) => all.map((one) => one.clientHeight));
		expect(Math.max(...heights), path).toBeLessThan(40);
	}
});

test('the menu and the page scroll apart', async ({ page }) => {
	await page.setViewportSize({ width: 1100, height: 260 });
	await logIn(page);
	await page.goto('/nas/radius');
	const menu = page.getByRole('banner');
	const scrolled = async () => [
		await page.evaluate(() => scrollY),
		await menu.evaluate((element) => element.scrollTop),
	];
	expect(await scrolled()).toEqual([0, 0]);

	await page.mouse.move(600, 130);
	await page.mouse.wheel(0, 60);
	await expect.poll(async () => (await scrolled())[0]).toBe(60);
	expect((await scrolled())[1]).toBe(0);
	expect((await menu.boundingBox())!.y).toBe(0);

	// Also when there is no more of the menu.
	await page.mouse.move(100, 130);
	await page.mouse.wheel(0, 1000);
	await expect(page.getByRole('button', { name: 'ログアウト' })).toBeInViewport({ ratio: 1 });
	await page.mouse.wheel(0, 1000);
	await page.waitForTimeout(200);
	expect((await scrolled())[0]).toBe(60);
});

test('a row can be opened and deleted from its menu', async ({ page }) => {
	await logIn(page);
	await page.goto('/supplicants/users/new');
	await page.getByLabel('ユーザー名', { exact: true }).fill('menu-1');
	await page.getByLabel('パスワード', { exact: true }).fill('a password of menu-1');
	await page.getByRole('dialog').getByRole('button', { name: '追加' }).click();
	await expect(page.getByRole('status')).toHaveText('追加しました。');
	await page.goto('/supplicants/users?search=menu-');

	const menu = page.getByRole('button', { name: 'menu-1の操作' });
	await menu.click();
	await page.getByRole('link', { name: '閲覧' }).click();
	const popup = page.getByRole('dialog', { name: 'menu-1' });
	await expect(popup).toBeVisible();
	// All that can be done stands on one line, with the dangerous one apart.
	const box = async (name: string) => (await popup.getByRole('button', { name }).boundingBox())!;
	const [remove, cancel] = [await box('削除'), await box('キャンセル')];
	expect(remove.y).toBe(cancel.y);
	expect(remove.x + remove.width).toBeLessThan(cancel.x - 40);
	await page.keyboard.press('Escape');
	await expect(popup).toBeHidden();
	await expect(menu).toBeFocused();

	// By keyboard only.
	await page.keyboard.press('Enter');
	await page.keyboard.press('Tab');
	await page.keyboard.press('Tab');
	await expect(page.getByRole('button', { name: '削除' })).toBeFocused();
	await page.keyboard.press('Enter');
	const question = page.getByRole('dialog', { name: 'menu-1を削除しますか?' });
	await expect(question.getByRole('button', { name: 'キャンセル' })).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(question).toBeHidden();
	await expect(menu).toBeFocused();

	await menu.click();
	await page.getByRole('button', { name: '削除' }).click();
	await question.getByRole('button', { name: '削除' }).click();
	await expect(page.getByRole('status')).toHaveText('削除しました。');
	await expect(question).toBeHidden();
	await expect(menu).toHaveCount(0);
	await expect(page).toHaveURL(/search=menu-/);
});

test('what a field means is told on request', async ({ page }) => {
	await logIn(page);
	const search = page.getByText('ユーザー名の一部で検索できます。');
	await expect(search).toBeHidden();
	await expect(
		page.getByRole('searchbox', { name: '検索', exact: true }),
	).toHaveAccessibleDescription(/一部で検索できます/);
	await page.getByRole('button', { name: '説明' }).hover();
	await expect(search).toBeVisible();
	await search.hover();
	await expect(search).toBeVisible();
	await page.getByRole('heading', { name: '認証対象' }).hover();
	await expect(search).toBeHidden();

	await page.goto('/supplicants/users/new');
	const popup = page.getByRole('dialog');
	const vlan = popup.getByText('スイッチやAPの設定に従います');
	await popup.getByLabel('保存形式').focus();
	await page.keyboard.press('Tab');
	await page.keyboard.press('Enter');
	await expect(vlan).toBeVisible();
	await expect(vlan).toBeInViewport({ ratio: 1 });
	// Only the text goes away, not the form.
	await page.keyboard.press('Escape');
	await expect(vlan).toBeHidden();
	await expect(popup).toBeVisible();
	await page.keyboard.press('Tab');
	await expect(popup.getByLabel('VLAN')).toBeFocused();
});

test('a device', async ({ page }) => {
	await logIn(page);
	await page.goto('/supplicants/devices/new');
	await page.getByLabel('MACアドレス', { exact: true }).fill('0011.22AA.BBCC');
	await page.getByRole('button', { name: '追加' }).click();
	await expect(page.getByRole('status')).toHaveText('追加しました。');
	await page.getByRole('link', { name: '00:11:22:aa:bb:cc' }).click();
	await expect(page.getByRole('heading', { name: '00:11:22:aa:bb:cc' })).toBeVisible();
	await page.getByLabel('VLAN').fill('30');
	await page.getByRole('button', { name: '変更' }).click();
	await expect(page.getByRole('status')).toHaveText('変更しました。');
	await page.getByRole('link', { name: '認証対象' }).click();
	await page.getByRole('link', { name: '端末' }).click();
	await expect(page).toHaveURL(/\/supplicants\/devices$/);
	await page.getByRole('searchbox').fill('22-AA');
	await expect(page).toHaveURL(/search=22-AA/);
	await expect(page.getByRole('row', { name: '00:11:22:aa:bb:cc 30' })).toBeVisible();
	await page.getByRole('link', { name: '00:11:22:aa:bb:cc' }).click();
	await remove(page);
});

test('a NAS with a shared secret', async ({ page }) => {
	await logIn(page);
	await page.goto('/nas/radius/new');
	await page.getByLabel('名称', { exact: true }).fill('switch-1');
	await page.getByLabel('アドレス', { exact: true }).fill('192.0.2.10');
	await page.getByRole('button', { name: '自動生成' }).click();
	await expect(page.getByLabel('共有シークレット')).toHaveValue(/^[\w-]{32}$/);
	await page.getByRole('button', { name: '追加' }).click();
	await expect(page.getByRole('status')).toHaveText('追加しました。');
	await page.getByRole('link', { name: 'switch-1' }).click();
	await expect(page.getByLabel('共有シークレット')).toHaveValue('');
	await expect(page.getByLabel('Message-Authenticator')).toBeChecked();
	await page.getByLabel('MAC認証の許可').check();
	await page.getByRole('button', { name: '変更' }).click();
	await expect(page.getByRole('status')).toHaveText('変更しました。');
	expect(await (await api(page, '/api/clients/switch-1')).json()).toEqual({
		name: 'switch-1',
		address: '192.0.2.10/32',
		mac_authentication: true,
		status_server: true,
		require_message_authenticator: true,
	});
	await page.getByRole('link', { name: 'switch-1' }).click();
	await remove(page);
});

test('a NAS with a certificate', async ({ page }) => {
	await logIn(page);
	await page.goto('/nas/radsec/new');
	await page.getByLabel('名称', { exact: true }).fill('ap-1');
	await page.getByLabel('証明書名', { exact: true }).fill('AP-1.example.com');
	await page.getByRole('button', { name: '追加' }).click();
	await page.getByRole('link', { name: 'ap-1', exact: true }).click();
	await expect(page.getByLabel('証明書名', { exact: true })).toHaveValue('ap-1.example.com');
	await page.getByLabel('アドレス', { exact: true }).fill('192.0.2.0/24');
	await page.getByRole('button', { name: '変更' }).click();
	await expect(page.getByRole('status')).toHaveText('変更しました。');
	await page.getByRole('link', { name: 'ap-1', exact: true }).click();
	await page.getByLabel('アドレス', { exact: true }).fill('');
	await page.getByRole('button', { name: '変更' }).click();
	await expect(page.getByRole('dialog')).toHaveCount(0);
	await page.getByRole('link', { name: 'ap-1', exact: true }).click();
	await expect(page.getByLabel('アドレス', { exact: true })).toHaveValue('');
	expect((await (await api(page, '/api/radsec-clients/ap-1')).json()).address).toBeNull();
	await remove(page);
});

test('both kinds of NAS are on one page, as tabs', async ({ page }) => {
	await logIn(page);
	await page.getByRole('link', { name: 'NAS', exact: true }).click();
	const tabs = page.getByRole('navigation', { name: 'NASの種別' });
	await expect(tabs.getByRole('link', { name: 'RADIUS' })).toHaveAttribute('aria-current', 'page');
	await tabs.getByRole('link', { name: 'RadSec' }).click();
	await expect(page).toHaveURL(/\/nas\/radsec$/);
	await expect(tabs.getByRole('link', { name: 'RadSec' })).toHaveAttribute('aria-current', 'page');
	const menu = page.getByRole('navigation', { name: 'メニュー' });
	await expect(menu.getByRole('link', { name: 'NAS' })).toHaveAttribute('aria-current', 'page');
	await page.getByRole('link', { name: '追加' }).click();
	await expect(page.getByRole('heading', { name: 'NAS(RadSec)の追加' })).toBeVisible();
});

test('an address without a tab leads to the first one', async ({ page }) => {
	await logIn(page);
	for (const [path, first] of [
		['/', '/supplicants/users'],
		['/supplicants', '/supplicants/users'],
		['/nas', '/nas/radius'],
	] as const) {
		await page.goto(path);
		await expect(page).toHaveURL(first);
		await expect(page.getByRole('searchbox')).toBeVisible();
	}
	await page.goto('/history');
	await expect(page).toHaveURL('/history/connections');
	await expect(page.getByRole('heading', { name: '接続履歴' })).toBeVisible();
});

test('users and devices are on one page, as tabs', async ({ page }) => {
	await logIn(page);
	const tabs = page.getByRole('navigation', { name: '認証対象の種別' });
	await expect(tabs.getByRole('link', { name: 'ユーザー' })).toHaveAttribute(
		'aria-current',
		'page',
	);
	await tabs.getByRole('link', { name: '端末' }).click();
	await expect(page).toHaveURL(/\/supplicants\/devices$/);
	await expect(tabs.getByRole('link', { name: '端末' })).toHaveAttribute('aria-current', 'page');
	const menu = page.getByRole('navigation', { name: 'メニュー' });
	await expect(menu.locator('[aria-current]')).toHaveText('認証対象');
	await expect(page.getByText('パスワードを入力できない端末')).toBeVisible();
});

test('changing the own password', async ({ page }) => {
	await logIn(page);
	await page.getByRole('link', { name: 'パスワード変更' }).click();
	const change = async (current: string, next: string, again = next) => {
		await page.getByLabel('現在のパスワード').fill(current);
		await page.getByLabel('新しいパスワード', { exact: true }).fill(next);
		await page.getByLabel('新しいパスワード(確認)').fill(again);
		await page.getByRole('button', { name: '変更' }).click();
	};
	const NEW = 'a new long password';
	await change(PASSWORD, NEW, `${NEW}.`);
	await expect(page.getByRole('alert')).toContainText('一致しません');
	await change('typed by mistake', NEW);
	await expect(page.getByRole('alert')).toContainText('現在のパスワードが正しくありません');
	// To the same one, so that the other tests can still log in.
	await change(PASSWORD, PASSWORD);
	await expect(page.getByRole('status')).toContainText('パスワードを変更しました');
	await expect(page.getByLabel('現在のパスワード')).toHaveValue('');
});

test('connections', async ({ page }) => {
	await logIn(page);
	await page.getByRole('link', { name: '接続履歴' }).click();
	await expect(page.getByRole('row')).toHaveCount(4);
	await expect(page.getByRole('button', { name: '削除' })).toHaveCount(0);
	await page.getByLabel('ユーザー').fill('carol');
	await page.getByLabel('状態').selectOption('接続中');
	await page.getByRole('button', { name: '絞り込み' }).click();
	await expect(page).toHaveURL(/user=carol.*active=true/);
	await expect(page.getByRole('row')).toHaveCount(2);
	await page.goto('/history/connections?user=carol');
	await expect(page.getByRole('row', { name: /2時間0分.*1\.5 MB.*25\.0 MB/ })).toBeVisible();
	await remove(page);
	await expect(page.getByRole('row')).toHaveCount(2);
	await page.goto('/history/connections?user=nobody');
	await expect(page.getByText('該当する接続はありません')).toBeVisible();
});

test('who did what', async ({ page }) => {
	await logIn(page);
	await page.goto('/supplicants/users/new');
	await page.getByLabel('ユーザー名', { exact: true }).fill('many-001');
	await page.getByLabel('パスワード').fill('wonder land');
	await page.getByRole('button', { name: '追加' }).click();
	await expect(page.getByRole('alert')).toBeVisible();
	await page.goto('/history/connections?mac=02:00:00:00:00:02');
	await page.getByRole('link', { name: '操作履歴' }).click();
	const rows = page.getByRole('row');
	await expect(rows.nth(1)).toContainText('表示');
	await expect(rows.nth(1)).toContainText('02:00:00:00:00:02');
	await expect(rows.nth(2)).toContainText('many-001');
	await expect(rows.nth(2)).toContainText('失敗(already_exists)');
	await expect(rows.nth(2)).toContainText('パスワード');
	await page.getByLabel('管理者').fill('nobody');
	await page.getByRole('button', { name: '絞り込み' }).click();
	await expect(page.getByText('該当する操作はありません')).toBeVisible();
});
