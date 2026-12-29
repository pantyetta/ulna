import type { ClientChange } from '#lib/api/clients.ts';
import { flag, secret, text } from '#lib/fields.ts';

export function fields(form: FormData): ClientChange {
	const shared = secret(form, 'secret');
	return {
		address: text(form, 'address'),
		mac_authentication: flag(form, 'mac_authentication'),
		status_server: flag(form, 'status_server'),
		require_message_authenticator: flag(form, 'require_message_authenticator'),
		...(shared && { secret: shared }),
	};
}
