import { type Part, request, segment, type Wanted } from './request.ts';

export interface User {
	name: string;
	vlan: number | null;
}

export interface UserChange {
	password?: string;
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
