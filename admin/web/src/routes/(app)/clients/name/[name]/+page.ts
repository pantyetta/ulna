import { clients } from '#lib/api/clients.ts';
import { read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ params }) => read(() => clients.get(params.name));
