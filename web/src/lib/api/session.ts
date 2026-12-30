import { request } from './request.ts';

export interface Administrator {
	name: string;
}

export const logIn = (name: string, password: string) =>
	request<Administrator>('POST', '/api/login', { body: { name, password } });

export const logOut = () => request<void>('POST', '/api/logout');

export const me = () => request<Administrator>('GET', '/api/me');
