import type { RadSecClientChange } from '#lib/api/radsec-clients.ts';
import { flag, text } from '#lib/fields.ts';

export function fields(form: FormData): RadSecClientChange {
	return {
		certificate_name: text(form, 'certificate_name'),
		address: text(form, 'address') || null,
		mac_authentication: flag(form, 'mac_authentication'),
		status_server: flag(form, 'status_server'),
	};
}
