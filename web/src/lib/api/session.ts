import { request } from './request.ts';

export interface Administrator {
	name: string;
}

export const logIn = (name: string, password: string) =>
	request<Administrator>('POST', '/api/login', { body: { name, password } });

export const logOut = () => request<void>('POST', '/api/logout');

/** Ends the other logins of this administrator. */
export const changePassword = (current: string, next: string) =>
	request<void>('POST', '/api/password', { body: { current, new: next } });

export const me = () => request<Administrator>('GET', '/api/me');
