/** `code` as the server says it, or `unreachable`. */
export class ApiError extends Error {
	readonly status: number;
	readonly code: string;

	constructor(status: number, code: string, message: string) {
		super(message);
		this.status = status;
		this.code = code;
	}
}

export interface Part<T> {
	items: T[];
	next: string | null;
}

/** Which part of a list the address of the page asks for. */
export interface Wanted {
	search: string | null;
	after: string | null;
}

type Query = Record<string, string | number | boolean | null | undefined>;

interface Options {
	query?: Query;
	body?: object;
}

/** A part of a path. "." and ".." would name another path, so nothing can have these names. */
export function segment(name: string): string {
	if (name === '' || name === '.' || name === '..') {
		throw new ApiError(422, 'invalid_value', 'this name is not possible');
	}
	return encodeURIComponent(name);
}

/** The browser adds the cookie that shows who has logged in. */
export async function request<T>(method: string, path: string, options: Options = {}): Promise<T> {
	const target = new URL(path, location.origin);
	for (const [name, value] of Object.entries(options.query ?? {})) {
		if (value !== null && value !== undefined) target.searchParams.set(name, String(value));
	}
	let status: number;
	let text: string;
	try {
		const response = await fetch(target, {
			method,
			headers: options.body ? { 'Content-Type': 'application/json' } : {},
			body: options.body ? JSON.stringify(options.body) : null,
			redirect: 'error',
			cache: 'no-store',
			// Longer than ulna-admin waits for others, so that its answer arrives.
			signal: AbortSignal.timeout(30_000),
		});
		status = response.status;
		text = await response.text();
		if (response.ok) return (text ? JSON.parse(text) : undefined) as T;
	} catch (problem) {
		const { message, cause } = problem as Error;
		throw new ApiError(503, 'unreachable', cause instanceof Error ? cause.message : message);
	}
	let code = 'unknown';
	let message = `status ${status}`;
	try {
		({ code, message } = JSON.parse(text));
	} catch {
		// Not from ulna-admin, but from something in between.
	}
	throw new ApiError(status, code, message);
}
