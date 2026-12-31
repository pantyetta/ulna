import { type Part, request, segment, type Wanted } from './request.ts';

/** A NAS that speaks RADIUS over UDP. */
export interface Client {
	name: string;
	address: string;
	require_message_authenticator: boolean;
	mac_authentication: boolean;
	status_server: boolean;
}

export type ClientChange = Partial<Omit<Client, 'name'>> & { secret?: string };

const path = (name: string) => `/api/clients/${segment(name)}`;

export const clients = {
	list: (wanted: Wanted) => request<Part<Client>>('GET', '/api/clients', { query: { ...wanted } }),
	get: (name: string) => request<Client>('GET', path(name)),
	create: (name: string, body: ClientChange) =>
		request<Client>('POST', '/api/clients', { body: { ...body, name } }),
	change: (name: string, body: ClientChange) => request<Client>('PATCH', path(name), { body }),
	delete: (name: string) => request<void>('DELETE', path(name)),
};
