import { radsecClients } from '#lib/api/radsec-clients.ts';
import type { List } from '#lib/list.ts';

export const LIST: List = {
	path: '/nas/radsec',
	one: (name) => `/nas/radsec/name/${encodeURIComponent(name)}`,
	remove: (name) => radsecClients.delete(name),
	effect: 'このNASからの認証がすべて拒否されます。',
};
