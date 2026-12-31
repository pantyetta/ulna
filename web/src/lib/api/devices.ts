import { type Part, request, segment, type Wanted } from './request.ts';

export interface Device {
	mac: string;
	vlan: number | null;
}

const path = (mac: string) => `/api/devices/${segment(mac)}`;

export const devices = {
	list: (wanted: Wanted) => request<Part<Device>>('GET', '/api/devices', { query: { ...wanted } }),
	get: (mac: string) => request<Device>('GET', path(mac)),
	create: (mac: string, vlan: number | null) =>
		request<Device>('POST', '/api/devices', { body: { mac, vlan } }),
	change: (mac: string, vlan: number | null) =>
		request<Device>('PATCH', path(mac), { body: { vlan } }),
	delete: (mac: string) => request<void>('DELETE', path(mac)),
};
