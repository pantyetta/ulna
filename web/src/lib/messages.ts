/** What to tell people about a `code` of the server. */
export function describe(code: string, message: string): string {
	switch (code) {
		case 'wrong_login':
			return '名前かパスワードが違います。';
		case 'too_many_logins':
			return '続けて間違えたので、しばらくログインできません。15分後にやり直してください。';
		case 'already_exists':
			return '同じ名前のものがすでにあります。何も変えていません。';
		case 'conflict':
			return '同じアドレスか証明書の名前のNASが、すでにあります。';
		case 'not_found':
			return '見つかりません。すでに消されたかもしれません。';
		case 'invalid_value':
		case 'invalid_request':
			return `使えない値があります(${message})。`;
		case 'too_large':
			return '入力が長すぎます。';
		case 'wrong_origin':
			return 'このアドレスからは変更できません。ulna-adminのpublic_urlの設定を確かめてください。';
		case 'unreachable':
			return 'ulna-adminにつながりません。変更が済んだかは、読み直して確かめてください。';
		case 'ulna_api_unreachable':
			return 'ulna-apiにつながりません。変更が済んだかは、読み直して確かめてください。';
		case 'database_unavailable':
			return 'ulnaのDBが応答しません。変更が済んだかは、読み直して確かめてください。';
		case 'admin_database_unavailable':
			return 'ulna-adminのDBが応答しません。変更は始めていません。';
		default:
			return `エラーが起きました(${code})。ulna-adminのログを見てください。`;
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
	connections: '接続',
	login: '',
};

export const FIELD: Record<string, string> = {
	password: 'パスワード',
	storage: '保存の形',
	vlan: 'VLAN',
	address: 'アドレス',
	secret: '共有シークレット',
	certificate_name: '証明書の名前',
	mac_authentication: 'MAC認証',
	status_server: '死活確認',
	require_message_authenticator: 'Message-Authenticator',
};

export const vlanText = (vlan: number | null) => (vlan === null ? '指定なし' : String(vlan));
