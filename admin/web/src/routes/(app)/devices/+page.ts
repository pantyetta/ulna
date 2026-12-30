import { devices } from '#lib/api/devices.ts';
import { find, read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ url }) => {
	find(url, '/devices');
	return read(() => devices.list(url.searchParams.get('after')));
};
