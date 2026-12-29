import { devices } from '#lib/api/devices.ts';
import { read } from '#lib/read.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ params }) => read(() => devices.get(params.mac));
