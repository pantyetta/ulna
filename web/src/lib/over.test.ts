import assert from 'node:assert/strict';
import { test } from 'node:test';
import { over } from './over.ts';

test('the list stays as it is, but old news does not', () => {
	const at = (query: string) => new URL(`http://localhost/supplicants/users${query}`);
	assert.equal(over(at(''), '/supplicants/users/new'), '/supplicants/users/new');
	assert.equal(over(at('?done=changed'), '/supplicants/users'), '/supplicants/users');
	assert.equal(
		over(at('?after=a%26b&search=x+y&done=changed'), '/supplicants/users', 'deleted'),
		'/supplicants/users?search=x+y&after=a%26b&done=deleted',
	);
});
