import { type Part, request, segment, type Wanted } from './request.ts';

/** A NAS that speaks RadSec: known by its certificate, without a shared secret. */
export interface RadSecClient {
	name: string;
	certificate_name: string;
	address: string | null;
	mac_authentication: boolean;
	status_server: boolean;
}

export type RadSecClientChange = Partial<Omit<RadSecClient, 'name'>>;

const path = (name: string) => `/api/radsec-clients/${segment(name)}`;

export const radsecClients = {
	list: (wanted: Wanted) =>
		request<Part<RadSecClient>>('GET', '/api/radsec-clients', { query: { ...wanted } }),
	get: (name: string) => request<RadSecClient>('GET', path(name)),
	create: (name: string, body: RadSecClientChange) =>
		request<RadSecClient>('POST', '/api/radsec-clients', { body: { ...body, name } }),
	change: (name: string, body: RadSecClientChange) =>
		request<RadSecClient>('PATCH', path(name), { body }),
	delete: (name: string) => request<void>('DELETE', path(name)),
};
