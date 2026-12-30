import { ApiError } from './api/request.ts';

export const text = (form: FormData, name: string) => String(form.get(name) ?? '').trim();

/** Not trimmed: spaces may belong to a password. */
export const secret = (form: FormData, name: string) => String(form.get(name) ?? '');

export const flag = (form: FormData, name: string) => form.get(name) === 'on';

/** Empty for none. ulna-api checks the range. */
export function vlan(form: FormData): number | null {
	const value = text(form, 'vlan');
	if (value === '') return null;
	if (!/^\d{1,5}$/.test(value)) throw new ApiError(422, 'invalid_value', 'vlan');
	return Number(value);
}
