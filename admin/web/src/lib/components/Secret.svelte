<script lang="ts">
	import Row from './Row.svelte';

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
	hint="NASにも同じものを設定します。後から見ることはできません。{required
		? ''
		: '空なら変えません。'}"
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
			<button type="button" onclick={generate}>安全なものを作る</button>
		</div>
	{/snippet}
</Row>

<style>
	div {
		display: flex;
		gap: 8px;
	}
</style>
