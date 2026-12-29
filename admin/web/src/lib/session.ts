/** Whether this tab has seen that someone is logged in: only then can it end. */
let begun = false;

export const session = {
	begin() {
		begun = true;
	},
	/** Where to go when the server does not know us. */
	end(): string {
		const path = begun ? '/login?ended' : '/login';
		begun = false;
		return path;
	},
};
