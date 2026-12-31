<script lang="ts" generics="Item">
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import type { Part } from '#lib/api/request.ts';
	import type { List } from '#lib/list.ts';
	import { over } from '#lib/over.ts';
	import DeleteItem from './DeleteItem.svelte';
	import ListTools from './ListTools.svelte';
	import Next from './Next.svelte';
	import RowMenu from './RowMenu.svelte';

	interface Props {
		list: List;
		data: Part<Item> & { search: string | null };
		/** Says what is searched. */
		hint: string;
		/** The titles, that of the name first. */
		columns: string[];
		/** What `list` calls it. */
		name: (item: Item) => string;
		mono?: boolean;
		/** The cells after the name. */
		cells: Snippet<[Item]>;
	}
	let { list, data, hint, columns, name, mono = false, cells }: Props = $props();

	let removing = $state<string>();
</script>

<ListTools {hint} add="{list.path}/new" />

{#if data.items.length}
	<div class="scroll" data-sveltekit-reset="false">
		<table>
			<thead>
				<tr>
					{#each columns as column (column)}<th>{column}</th>{/each}
					<th class="tools" aria-label="操作"></th>
				</tr>
			</thead>
			<tbody>
				{#each data.items as item (name(item))}
					<tr>
						<th scope="row">
							<a class={{ mono }} href={over(page.url, list.one(name(item)))}>{name(item)}</a>
						</th>
						{@render cells(item)}
						<RowMenu
							name={name(item)}
							href={over(page.url, list.one(name(item)))}
							remove={() => (removing = name(item))}
						/>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else if data.search}
	<p>「{data.search}」に該当する項目はありません。</p>
{:else}
	<p>登録がありません。「追加」から登録します。</p>
{/if}
<Next next={data.next} />
<DeleteItem {list} bind:name={removing} />
