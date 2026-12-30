import { type Part, request } from './request.ts';

/** `Session` in ulna-api; called so here to keep it apart from logins. */
export interface Connection {
	id: number;
	client: string;
	nas: string;
	user_name: string | null;
	calling_station: string | null;
	called_station: string | null;
	nas_port: string | null;
	framed_ip: string | null;
	started_at: string;
	updated_at: string;
	stopped_at: string | null;
	duration_seconds: number | null;
	input_octets: number | null;
	output_octets: number | null;
	terminate_cause: string | null;
}

export interface Filter {
	user: string | null;
	mac: string | null;
	client: string | null;
	active: boolean | null;
}

export const connections = {
	list: (filter: Filter, after: string | null) =>
		request<Part<Connection>>('GET', '/api/connections', { query: { ...filter, after } }),
	delete: (of: { user: string } | { mac: string }) =>
		request<{ deleted: number }>('DELETE', '/api/connections', { query: of }),
};
