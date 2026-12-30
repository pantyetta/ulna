import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bytes, duration } from './units.ts';

test('sizes', () => {
	const sizes = [null, 0, 999, 1000, 2_500_000, 3e18].map(bytes);
	assert.deepEqual(sizes, ['-', '0 B', '999 B', '1.0 kB', '2.5 MB', '3000.0 PB']);
});

test('times', () => {
	const times = [null, 5, 65, 3600, 90_061].map(duration);
	assert.deepEqual(times, ['-', '5秒', '1分5秒', '1時間0分', '25時間1分']);
});
