import { devices } from '#lib/api/devices.ts';
import type { List } from '#lib/list.ts';

export const LIST: List = {
	path: '/supplicants/devices',
	one: (mac) => `/supplicants/devices/${encodeURIComponent(mac)}`,
	remove: (mac) => devices.delete(mac),
	effect: '次回以降の認証が拒否されます。現在の接続は切断されません。',
};
