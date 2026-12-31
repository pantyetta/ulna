import { devices } from '#lib/api/devices.ts';
import { read, wanted } from '#lib/read.ts';
import type { LayoutLoad } from './$types';

export const load: LayoutLoad = async ({ url }) => {
	const part = wanted(url);
	return { ...(await read(() => devices.list(part))), search: part.search };
};
