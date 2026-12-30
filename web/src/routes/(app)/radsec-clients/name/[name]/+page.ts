import { radsecClients } from '#lib/api/radsec-clients.ts';
import { read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ params }) => read(() => radsecClients.get(params.name));
