import { clients } from '#lib/api/clients.ts';
import type { List } from '#lib/list.ts';

export const LIST: List = {
	path: '/nas/radius',
	one: (name) => `/nas/radius/name/${encodeURIComponent(name)}`,
	remove: (name) => clients.delete(name),
	effect: 'このNASからの認証がすべて拒否されます。',
};
