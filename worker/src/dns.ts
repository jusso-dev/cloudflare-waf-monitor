/**
 * Says whether a DNS name has been deleted. Security Center can take days to notice, and
 * would go on warning about a record that is no longer there. If in doubt, says no.
 */
export async function isDeleted(name: string): Promise<boolean> {
	// Both are needed: a proxied CNAME only shows up as an address, and a CNAME whose
	// target is gone may only show up as a CNAME.
	const answers = await Promise.all(["A", "CNAME"].map((type) => hasAnswer(name, type)));
	return answers.every((answer) => answer === false);
}

async function hasAnswer(name: string, type: string): Promise<boolean | undefined> {
	try {
		const response = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
			headers: { Accept: "application/dns-json" },
			signal: AbortSignal.timeout(10_000),
		});
		if (!response.ok) {
			await response.body?.cancel();
			return undefined;
		}
		const { Status, Answer } = await response.json<{ Status: number; Answer?: unknown[] | null }>();
		if (Answer?.length) return true;
		// 0 is "no error" and 3 is "no such name". Anything else is a failed lookup.
		return Status === 0 || Status === 3 ? false : undefined;
	} catch {
		return undefined;
	}
}
