import { error, redirect } from '@sveltejs/kit';
import { ApiError } from './api/request.ts';
import { describe } from './messages.ts';
import { session } from './session.ts';

/** For `load`: shows a page about the problem if the server refuses. */
export async function read<T>(work: () => Promise<T>): Promise<T> {
	try {
		return await work();
	} catch (problem) {
		if (!(problem instanceof ApiError)) throw problem;
		if (problem.status === 401) redirect(303, session.end());
		error(problem.status, describe(problem.code, problem.message));
	}
}

/** Where the search on top of a list leads, if someone used it. */
export function find({ searchParams }: URL, path: string): void {
	const name = searchParams.get('find')?.trim();
	if (name) redirect(303, `${path}/${encodeURIComponent(name)}`);
}
