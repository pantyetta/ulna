import { me } from '#lib/api/session.ts';
import { read } from '#lib/read.ts';
import { session } from '#lib/session.ts';
import type { LayoutLoad } from './$types';

export const load: LayoutLoad = async () => {
	const administrator = await read(me);
	session.begin();
	return { administrator };
};
