<script lang="ts">
	import { STORAGE } from '#lib/messages.ts';
	import Input from './Input.svelte';
	import Row from './Row.svelte';

	let { storage = null, isNew = false }: { storage?: string | null; isNew?: boolean } = $props();

	const chosen = $derived(storage ?? 'argon2');
</script>

<Input
	label="パスワード"
	hint={isNew ? undefined : '空なら変えません。'}
	name="password"
	type="password"
	autocomplete="new-password"
	required={isNew}
/>
<Row
	label="保存の形"
	hint="Argon2が最も安全です(EAP-TTLS/PAP)。PEAPを使う人だけNTハッシュにします。平文はCHAPとEAP-MD5のためのもので、勧めません。{isNew
		? ''
		: '形を変えるには、パスワードも入れ直します。'}"
>
	{#snippet children(ties)}
		<select {...ties} name="storage">
			{#each Object.entries(STORAGE) as [value, title] (value)}
				<option {value} selected={value === chosen}>{title}</option>
			{/each}
		</select>
	{/snippet}
</Row>
