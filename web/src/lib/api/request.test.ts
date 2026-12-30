import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { ApiError, request, segment } from './request.ts';

let seen: IncomingMessage | undefined;
let answer: (response: ServerResponse) => void = () => {};
const server = createServer((incoming, response) => {
	seen = incoming;
	answer(response);
});

before(async () => {
	await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
	const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
	Object.assign(globalThis, { location: { origin } });
});
after(() => server.close());

const failure = (status: number, code: string) => (problem: unknown) =>
	problem instanceof ApiError && problem.status === status && problem.code === code;

test('leaves out what is not set', async () => {
	answer = (response) => response.end('{"items": [], "next": null}');
	const query = { limit: 5, after: 'a&b', user: undefined, mac: null };
	assert.deepEqual(await request('GET', '/api/users', { query }), { items: [], next: null });
	assert.equal(seen?.url, '/api/users?limit=5&after=a%26b');
});

test('an empty answer is fine', async () => {
	answer = (response) => response.writeHead(204).end();
	assert.equal(await request('DELETE', '/api/users/a'), undefined);
});

test('errors keep their code', async () => {
	answer = (response) => response.writeHead(409).end('{"code": "conflict", "message": "m"}');
	await assert.rejects(request('GET', '/'), failure(409, 'conflict'));
	answer = (response) => response.writeHead(502).end('<html>');
	await assert.rejects(request('GET', '/'), failure(502, 'unknown'));
	answer = (response) => response.destroy();
	await assert.rejects(request('GET', '/'), failure(503, 'unreachable'));
});

test('is not sent elsewhere', async () => {
	answer = (response) => response.writeHead(302, { Location: 'http://127.0.0.1:1/' }).end();
	await assert.rejects(request('GET', '/'), failure(503, 'unreachable'));
});

test('a name stays one part of the path', () => {
	assert.equal(segment('a/b?c 日'), 'a%2Fb%3Fc%20%E6%97%A5');
	for (const name of ['', '.', '..']) {
		assert.throws(() => segment(name), failure(422, 'invalid_value'));
	}
});
