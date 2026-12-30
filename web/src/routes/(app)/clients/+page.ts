import { clients } from '#lib/api/clients.ts';
import { find, read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ url }) => {
	find(url, '/clients/name');
	return read(() => clients.list(url.searchParams.get('after')));
};
