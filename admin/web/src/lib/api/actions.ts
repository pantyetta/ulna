import { type Part, request } from './request.ts';

/** What an administrator did. */
export interface Action {
	id: number;
	at: string;
	administrator: string;
	address: string;
	action: string;
	kind: string;
	name: string;
	/** What was given; the values are not on record. */
	fields: string[];
	/** `ok` or the code of an error; null if nobody knows how it ended. */
	result: string | null;
}

export const actions = {
	list: (administrator: string | null, after: string | null) =>
		request<Part<Action>>('GET', '/api/actions', { query: { administrator, after } }),
};
