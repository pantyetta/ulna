/** What the list of one kind of thing and the popups over it have in common. */
export interface List {
	/** The address of the list. `new` below it adds something. */
	path: string;
	/** The address of the popup that shows one of them. */
	one: (name: string) => string;
	remove: (name: string) => Promise<unknown>;
	/** What it leads to when one of them is deleted. */
	effect: string;
}
