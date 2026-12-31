/** What to tell people about a `code` of the server. */
export function describe(code: string, message: string): string {
	switch (code) {
		case 'wrong_login':
			return 'ユーザー名またはパスワードが正しくありません。';
		case 'wrong_password':
			return '現在のパスワードが正しくありません。変更は行われていません。';
		case 'too_many_logins':
			return '連続して失敗したため、受付を停止しています。15分後に再試行してください。';
		case 'already_exists':
			return '同じ名前の登録がすでに存在します。変更は行われていません。';
		case 'conflict':
			return '同じアドレスまたは証明書名のNASがすでに存在します。';
		case 'not_found':
			return '見つかりません。すでに削除された可能性があります。';
		case 'invalid_value':
		case 'invalid_request':
			return `使用できない値があります(${message})。`;
		case 'too_large':
			return '入力が長すぎます。';
		case 'wrong_origin':
			return 'このアドレスからは変更できません。ulna-adminのpublic_urlの設定を確認してください。';
		case 'unreachable':
			return 'ulna-adminに接続できません。変更の成否は、再読み込みして確認してください。';
		case 'ulna_api_unreachable':
			return 'ulna-apiに接続できません。変更の成否は、再読み込みして確認してください。';
		case 'database_unavailable':
			return 'ulnaのDBが応答しません。変更の成否は、再読み込みして確認してください。';
		case 'admin_database_unavailable':
			return 'ulna-adminのDBが応答しません。変更は開始されていません。';
		default:
			return `エラーが発生しました(${code})。ulna-adminのログを確認してください。`;
	}
}

export const STORAGE = {
	argon2: 'Argon2',
	nt_hash: 'NTハッシュ',
	cleartext: '平文',
} as const;

export const NOTICE: Record<string, string> = {
	created: '追加しました。',
	changed: '変更しました。',
	deleted: '削除しました。',
	password: 'パスワードを変更しました。ほかの場所のログインは無効になりました。',
};

export const ACTION: Record<string, string> = {
	create: '追加',
	change: '変更',
	delete: '削除',
	view: '表示',
	log_in: 'ログイン',
	log_out: 'ログアウト',
};

export const KIND: Record<string, string> = {
	user: 'ユーザー',
	device: '端末',
	client: 'NAS(RADIUS)',
	radsec_client: 'NAS(RadSec)',
	connections: '接続履歴',
	administrator: '管理者',
	login: '',
};

export const FIELD: Record<string, string> = {
	password: 'パスワード',
	storage: '保存形式',
	vlan: 'VLAN',
	address: 'アドレス',
	secret: '共有シークレット',
	certificate_name: '証明書名',
	mac_authentication: 'MAC認証',
	status_server: '死活確認',
	require_message_authenticator: 'Message-Authenticator',
};

export const vlanText = (vlan: number | null) => (vlan === null ? '指定なし' : String(vlan));
