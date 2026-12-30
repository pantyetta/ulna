export function bytes(count: number | null): string {
	if (count === null) return '-';
	const units = ['B', 'kB', 'MB', 'GB', 'TB', 'PB'];
	let unit = 0;
	while (count >= 1000 && unit < units.length - 1) {
		count /= 1000;
		unit += 1;
	}
	return `${unit === 0 ? count : count.toFixed(1)} ${units[unit]}`;
}

export function duration(seconds: number | null): string {
	if (seconds === null) return '-';
	const [hours, minutes] = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60];
	if (hours) return `${hours}時間${minutes}分`;
	return minutes ? `${minutes}分${seconds % 60}秒` : `${seconds}秒`;
}
