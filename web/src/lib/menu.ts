interface Page {
	path: string;
	title: string;
}

/**
 * The menu. The folders of the routes are the same: an entry with tabs is a
 * folder that leads to the first of them, and its tabs are the folders in it.
 */
export const MENU: readonly (Page & { tabs?: readonly Page[] })[] = [
	{
		path: '/supplicants',
		title: '認証対象',
		tabs: [
			{ path: '/supplicants/users', title: 'ユーザー' },
			{ path: '/supplicants/devices', title: '端末' },
		],
	},
	{
		path: '/nas',
		title: 'NAS',
		tabs: [
			{ path: '/nas/radius', title: 'RADIUS' },
			{ path: '/nas/radsec', title: 'RadSec' },
		],
	},
	{ path: '/history/connections', title: '接続履歴' },
	{ path: '/history/actions', title: '操作履歴' },
];

/** For `aria-current`: whether `pathname` is `path`, or below it. */
export const current = (pathname: string, path: string) =>
	pathname === path || pathname.startsWith(`${path}/`) ? 'page' : undefined;
