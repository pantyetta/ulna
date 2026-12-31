import { expect, type APIRequestContext, request as contexts, test } from '@playwright/test';
import { PASSWORD } from './common.ts';

const origin = process.env.ULNA_ADMIN_URL ?? '';

/** Someone who may do whatever a program can do, at an address of their own. */
const visitor = (address: string, headers: Record<string, string> = {}) =>
	contexts.newContext({
		baseURL: origin,
		extraHTTPHeaders: { Origin: origin, 'X-Test-Address': address, ...headers },
	});

const logIn = (who: APIRequestContext, password = PASSWORD, name = 'test') =>
	who.post('/api/login', { data: { name, password } });

const code = async (response: { json(): Promise<{ code: string }> }) =>
	(await response.json()).code;

test('nothing without a login, not even which paths exist', async () => {
	const stranger = await visitor('198.51.100.1');
	for (const path of ['me', 'users', 'users/a', 'connections', 'actions', 'nothing', 'a/b/c']) {
		for (const method of ['GET', 'POST', 'PATCH', 'DELETE']) {
			const answer = await stranger.fetch(`/api/${path}`, { method });
			expect(answer.status(), `${method} ${path}`).toBe(401);
		}
	}
	const forged = await visitor('198.51.100.1', { Cookie: `ulna-admin=${'A'.repeat(43)}` });
	expect((await forged.get('/api/me')).status()).toBe(401);
});

test('changes only from our own pages', async () => {
	const user = await visitor('198.51.100.2');
	expect((await logIn(user)).status()).toBe(200);
	const { cookies } = await user.storageState();
	const Cookie = cookies.map(({ name, value }) => `${name}=${value}`).join('; ');
	for (const Origin of ['https://evil.example', 'null', `${origin}.evil.example`, '']) {
		const other = await visitor('198.51.100.2', { Origin, Cookie });
		expect((await other.get('/api/me')).status()).toBe(200);
		for (const answer of [
			await other.delete('/api/users/many-001'),
			await other.post('/api/logout'),
			await logIn(other),
		]) {
			expect(answer.status()).toBe(403);
			expect(await code(answer)).toBe('wrong_origin');
		}
	}
	expect((await user.get('/api/users/many-001')).status()).toBe(200);
});

test('the cookie is out of reach for scripts, and logging out ends it', async () => {
	const user = await visitor('198.51.100.3');
	await logIn(user);
	const state = await user.storageState();
	expect(state.cookies).toMatchObject([{ httpOnly: true, sameSite: 'Strict', expires: -1 }]);
	const Cookie = `ulna-admin=${state.cookies[0]?.value}`;
	expect((await user.post('/api/logout')).status()).toBe(204);
	const copy = await visitor('198.51.100.3', { Cookie });
	expect((await copy.get('/api/me')).status()).toBe(401);
});

test('guessing stops, but only for the one who guesses', async () => {
	const guesser = await visitor('2001:db8:1:1::1');
	for (let n = 0; n < 5; n += 1) {
		expect(await code(await logIn(guesser, `wrong ${n}`))).toBe('wrong_login');
	}
	expect((await logIn(guesser)).status()).toBe(429);
	expect((await logIn(await visitor('2001:db8:1:1::2'))).status()).toBe(429);
	expect((await logIn(await visitor('2001:db8:1:2::1'))).status()).toBe(200);
	// Someone who is not there looks the same.
	const other = await visitor('198.51.100.4');
	expect(await code(await logIn(other, 'typed by mistake', 'nobody'))).toBe('wrong_login');
	// Even if all come at once.
	const swarm = await visitor('198.51.100.5');
	const answers = await Promise.all(Array.from({ length: 20 }, () => logIn(swarm, 'wrong')));
	const counted = answers.filter((answer) => answer.status() === 403);
	expect(counted.length).toBeLessThanOrEqual(5);
});

test('a new password needs the current one, and ends the other logins', async () => {
	const NEW = 'a new long password';
	const user = await visitor('198.51.100.8');
	const other = await visitor('198.51.100.9');
	await logIn(user);
	await logIn(other);
	const change = (current: string, next: string) =>
		user.post('/api/password', { data: { current, new: next } });
	expect(await code(await change(PASSWORD, 'short'))).toBe('invalid_value');
	expect(await code(await change('wrong', NEW))).toBe('wrong_password');
	expect((await other.get('/api/me')).status()).toBe(200);

	const { cookies: before } = await user.storageState();
	expect((await change(PASSWORD, NEW)).status()).toBe(204);
	try {
		expect((await user.get('/api/me')).status()).toBe(200);
		expect((await other.get('/api/me')).status()).toBe(401);
		const old = await visitor('198.51.100.8', { Cookie: `ulna-admin=${before[0]?.value}` });
		expect((await old.get('/api/me')).status()).toBe(401);
		expect(await code(await logIn(other))).toBe('wrong_login');
		expect((await logIn(other, NEW)).status()).toBe(200);
		const { items } = await (await user.get('/api/actions')).json();
		expect(items).toContainEqual(
			expect.objectContaining({
				action: 'change',
				kind: 'administrator',
				name: 'test',
				fields: ['password'],
				result: 'ok',
			}),
		);
	} finally {
		// The other tests log in with the old one.
		expect((await change(NEW, PASSWORD)).status()).toBe(204);
	}
	for (let n = 0; n < 5; n += 1) {
		expect(await code(await change('wrong', NEW))).toBe('wrong_password');
	}
	expect((await change(PASSWORD, NEW)).status()).toBe(429);
});

test('bad requests are refused before anything happens', async () => {
	const user = await visitor('198.51.100.6');
	await logIn(user);
	const refused = async (method: string, path: string, data?: unknown) => {
		const answer = await user.fetch(path, { method, data });
		return `${answer.status()} ${await code(answer)}`;
	};
	expect(await refused('POST', '/api/users', { password: 'x' })).toBe('400 invalid_request');
	expect(await refused('POST', '/api/users', '[1]')).toBe('400 invalid_request');
	expect(await refused('POST', '/api/users', { name: '..', password: 'x' })).toBe(
		'422 invalid_value',
	);
	expect(await refused('POST', '/api/users', { name: 'a\0b', password: 'x' })).toBe(
		'422 invalid_value',
	);
	expect(await refused('PATCH', '/api/users/%2e%2e%2Ftokens', { vlan: 1 })).toBe('404 not_found');
	expect(await refused('PATCH', '/api/users/many-001', { vlam: 1 })).toMatch(/^4\d\d invalid_/);
	expect(await refused('POST', '/api/users', { name: 'a'.repeat(100_000) })).toBe('413 too_large');
	expect(await refused('PUT', '/api/users/a', {})).toBe('405 method_not_allowed');
	expect(await refused('DELETE', '/api/connections')).toBe('400 invalid_request');
	expect(await refused('DELETE', '/api/connections?user=a&mac=b')).toBe('400 invalid_request');
	expect(await refused('GET', '/api/users?limit=1')).toBe('400 invalid_request');
	expect(await refused('GET', '/api/nothing')).toBe('404 not_found');
});

test('answers cannot be kept, framed or taken for something else', async () => {
	const user = await visitor('198.51.100.7');
	await logIn(user);
	for (const path of ['/api/users', '/', '/users/name/a']) {
		const headers = (await user.get(path)).headers();
		expect(headers['x-content-type-options']).toBe('nosniff');
		expect(headers['content-security-policy']).toContain("frame-ancestors 'none'");
		expect(headers['cache-control']).toBe(path.startsWith('/api') ? 'no-store' : 'no-cache');
	}
});
