import { users } from '#lib/api/users.ts';
import { find, read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ url }) => {
	find(url, '/users/name');
	return read(() => users.list(url.searchParams.get('after')));
};
