import { users } from '#lib/api/users.ts';
import type { List } from '#lib/list.ts';

export const LIST: List = {
	path: '/supplicants/users',
	one: (name) => `/supplicants/users/name/${encodeURIComponent(name)}`,
	remove: (name) => users.delete(name),
	effect: '次回以降の認証が拒否されます。現在の接続は切断されません。接続履歴は残ります。',
};
