import { type Part, request, segment, type Wanted } from './request.ts';

export type Storage = 'argon2' | 'nt_hash' | 'cleartext';

export interface User {
	name: string;
	/** null if ulna cannot use the row. */
	storage: Storage | null;
	vlan: number | null;
}

export interface UserChange {
	password?: string;
	storage?: Storage;
	vlan?: number | null;
}

const path = (name: string) => `/api/users/${segment(name)}`;

export const users = {
	list: (wanted: Wanted) => request<Part<User>>('GET', '/api/users', { query: { ...wanted } }),
	get: (name: string) => request<User>('GET', path(name)),
	create: (name: string, body: UserChange & { password: string }) =>
		request<User>('POST', '/api/users', { body: { ...body, name } }),
	change: (name: string, body: UserChange) => request<User>('PATCH', path(name), { body }),
	delete: (name: string) => request<void>('DELETE', path(name)),
};
