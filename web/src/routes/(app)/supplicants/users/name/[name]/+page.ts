import { users } from '#lib/api/users.ts';
import { read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ params }) => read(() => users.get(params.name));
