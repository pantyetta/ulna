import { radsecClients } from '#lib/api/radsec-clients.ts';
import { read, wanted } from '#lib/read.ts';
import type { LayoutLoad } from './$types';

export const load: LayoutLoad = async ({ url }) => {
	const part = wanted(url);
	return { ...(await read(() => radsecClients.list(part))), search: part.search };
};
