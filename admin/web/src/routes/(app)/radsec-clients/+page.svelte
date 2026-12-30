<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import Next from '#lib/components/Next.svelte';
	import Search from '#lib/components/Search.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
</script>

<svelte:head><title>NAS(RadSec) - ulna</title></svelte:head>

<Notice />
<div class="head">
	<h1>NAS(RadSec)</h1>
	<Search label="名前(完全一致)" />
	<a class="button main" href="/radsec-clients/new">追加</a>
</div>
<p class="quiet">TLSで暗号化してつなぐ機器です。共有シークレットではなく、証明書で見分けます。</p>

{#if data.items.length}
	<div class="scroll">
		<table>
			<thead><tr><th>名前</th><th>証明書の名前</th><th>アドレス</th><th>MAC認証</th></tr></thead>
			<tbody>
				{#each data.items as client (client.name)}
					<tr>
						<th scope="row">
							<a href="/radsec-clients/name/{encodeURIComponent(client.name)}">{client.name}</a>
						</th>
						<td class="mono">{client.certificate_name}</td>
						<td>{client.address ?? 'どこからでも'}</td>
						<td>{client.mac_authentication ? '許す' : '-'}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else}
	<p>まだありません。「追加」から登録します。</p>
{/if}
<Next next={data.next} />
