<script lang="ts">
	import Notice from '#lib/components/Notice.svelte';
	import TabHead from '#lib/components/TabHead.svelte';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
</script>

<Notice />
<TabHead path="/supplicants" />
{@render children()}
