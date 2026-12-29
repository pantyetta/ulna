<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import Next from '#lib/components/Next.svelte';
	import Search from '#lib/components/Search.svelte';
	import { vlanText } from '#lib/messages.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
</script>

<svelte:head><title>端末 - ulna</title></svelte:head>

<Notice />
<div class="head">
	<h1>端末</h1>
	<Search label="MACアドレス" />
	<a class="button main" href="/devices/new">追加</a>
</div>
<p class="quiet">プリンターなど、パスワードを入れられない端末を、MACアドレスだけで通します。</p>

{#if data.items.length}
	<div class="scroll">
		<table>
			<thead><tr><th>MACアドレス</th><th>VLAN</th></tr></thead>
			<tbody>
				{#each data.items as device (device.mac)}
					<tr>
						<th scope="row">
							<a class="mono" href="/devices/{encodeURIComponent(device.mac)}">{device.mac}</a>
						</th>
						<td>{vlanText(device.vlan)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else}
	<p>まだ端末がありません。「追加」から登録します。</p>
{/if}
<Next next={data.next} />
