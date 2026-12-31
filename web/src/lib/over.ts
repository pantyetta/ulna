interface Address {
	searchParams: Pick<URLSearchParams, 'get'>;
}

/**
 * The address of a list, or of a popup over it, that leaves the list as it is
 * at `url`: the same search and the same part. `done` is what to say there.
 */
export function over({ searchParams }: Address, path: string, done?: string): string {
	const query = new URLSearchParams();
	for (const name of ['search', 'after']) {
		const value = searchParams.get(name);
		if (value) query.set(name, value);
	}
	if (done) query.set('done', done);
	return query.size ? `${path}?${query}` : path;
}
