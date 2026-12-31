import { clients } from '#lib/api/clients.ts';
import { read, wanted } from '#lib/read.ts';
import type { LayoutLoad } from './$types';

export const load: LayoutLoad = async ({ url }) => {
	const part = wanted(url);
	return { ...(await read(() => clients.list(part))), search: part.search };
};
