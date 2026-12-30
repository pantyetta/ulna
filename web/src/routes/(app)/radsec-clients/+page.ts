import { radsecClients } from '#lib/api/radsec-clients.ts';
import { find, read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ url }) => {
	find(url, '/radsec-clients/name');
	return read(() => radsecClients.list(url.searchParams.get('after')));
};
