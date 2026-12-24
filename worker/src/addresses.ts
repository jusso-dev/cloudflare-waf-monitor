import { BlockList, isIP } from "node:net";

/**
 * Reads a comma-separated list of IP addresses and ranges, and returns a function that
 * says whether an address is in it. An empty list matches nothing.
 */
export function addressMatcher(list: string): (address: string) => boolean {
	const ranges = new BlockList();
	for (const entry of list.split(",").map((part) => part.trim())) {
		if (!entry) continue;
		const [ip = "", size, ...rest] = entry.split("/");
		const version = isIP(ip);
		const longest = version === 6 ? 128 : 32;
		// Checked strictly: reading "203.0.113.7/" as "/0" would match everyone.
		if (!version || rest.length > 0 || (size !== undefined && !(/^\d+$/.test(size) && Number(size) <= longest))) {
			throw new Error(`"${entry}" in ALLOWED_IPS is not an IP address or range`);
		}
		ranges.addSubnet(ip, size === undefined ? longest : Number(size), version === 6 ? "ipv6" : "ipv4");
	}
	return (address) => {
		const version = isIP(address);
		return version !== 0 && ranges.check(address, version === 6 ? "ipv6" : "ipv4");
	};
}
