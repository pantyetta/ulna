import { connections } from '#lib/api/connections.ts';
import { read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url: { searchParams } }) => {
	const value = (name: string) => searchParams.get(name)?.trim() || null;
	const active = value('active');
	const filter = {
		user: value('user'),
		mac: value('mac'),
		client: value('client'),
		active: active === null ? null : active === 'true',
	};
	return { ...(await read(() => connections.list(filter, value('after')))), filter };
};
