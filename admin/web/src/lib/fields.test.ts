import assert from 'node:assert/strict';
import { test } from 'node:test';
import { flag, secret, text, vlan } from './fields.ts';

function form(values: Record<string, string>): FormData {
	const form = new FormData();
	for (const [name, value] of Object.entries(values)) form.set(name, value);
	return form;
}

test('spaces belong to passwords, but not to names', () => {
	const given = form({ name: ' alice ', password: ' p ', on: 'on' });
	assert.equal(text(given, 'name'), 'alice');
	assert.equal(secret(given, 'password'), ' p ');
	assert.deepEqual([flag(given, 'on'), flag(given, 'off')], [true, false]);
});

test('no VLAN is not VLAN 0', () => {
	assert.equal(vlan(form({ vlan: '' })), null);
	assert.equal(vlan(form({ vlan: '10' })), 10);
	assert.throws(() => vlan(form({ vlan: '1e3' })), /vlan/);
});
