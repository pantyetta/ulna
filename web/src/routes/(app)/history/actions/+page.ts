import { actions } from '#lib/api/actions.ts';
import { read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url: { searchParams } }) => {
	const administrator = searchParams.get('administrator')?.trim() || null;
	const part = await read(() => actions.list(administrator, searchParams.get('after')));
	return { ...part, administrator };
};
