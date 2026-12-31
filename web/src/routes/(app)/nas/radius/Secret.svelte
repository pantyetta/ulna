<script lang="ts">
	import Row from '#lib/components/Row.svelte';

	let { required = false }: { required?: boolean } = $props();

	let value = $state('');
	let shown = $state(false);

	function generate() {
		const random = crypto.getRandomValues(new Uint8Array(24));
		value = btoa(String.fromCharCode(...random))
			.replaceAll('+', '-')
			.replaceAll('/', '_');
		shown = true;
	}
</script>

<Row
	label="共有シークレット"
	{required}
	hint="保存後は表示できません。{required ? '' : '空の場合は変更しません。'}"
>
	{#snippet children(ties)}
		<div>
			<input
				{...ties}
				class="mono"
				name="secret"
				type={shown ? 'text' : 'password'}
				autocomplete="off"
				{required}
				bind:value
			/>
			<button type="button" onclick={generate}>自動生成</button>
		</div>
	{/snippet}
</Row>

<style>
	div {
		display: flex;
		gap: 8px;
	}
</style>
