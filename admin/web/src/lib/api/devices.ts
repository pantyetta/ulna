import { type Part, request, segment } from './request.ts';

export interface Device {
	mac: string;
	vlan: number | null;
}

const path = (mac: string) => `/api/devices/${segment(mac)}`;

export const devices = {
	list: (after: string | null) =>
		request<Part<Device>>('GET', '/api/devices', { query: { after } }),
	get: (mac: string) => request<Device>('GET', path(mac)),
	create: (mac: string, vlan: number | null) =>
		request<Device>('POST', '/api/devices', { body: { mac, vlan } }),
	change: (mac: string, vlan: number | null) =>
		request<Device>('PATCH', path(mac), { body: { vlan } }),
	delete: (mac: string) => request<void>('DELETE', path(mac)),
};
