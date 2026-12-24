// Looks up IP addresses in threat intelligence services. Each service is optional and
// is used only when its key is set. If one fails, the report goes out without it.

import { isIP } from "node:net";

export interface IntelSettings {
	abuseIpDbKey: string;
	shodanKey: string;
	/** Your own service. See "Your own lookup service" in the README. */
	custom: { name: string; url: string; key: string };
}

export interface Intel {
	/** A service has strong evidence that this address is hostile. */
	malicious: boolean;
	/** Who runs the network, when known. */
	network: string;
	/** One short finding per service, such as "AbuseIPDB 100% (2,431 reports)". */
	findings: string[];
}

export interface IntelResult {
	/** Names of the services that were asked. */
	services: string[];
	addresses: Map<string, Intel>;
	problems: string[];
}

// AbuseIPDB's own guidance is to treat 75% and above as confidently abusive.
const MALICIOUS_SCORE = 75;
const TIMEOUT_MS = 15_000;
const count = new Intl.NumberFormat("en-AU");

async function getJson<T>(url: string, init: RequestInit = {}): Promise<T | null> {
	// The original error is dropped on purpose: it can include the URL, and Shodan
	// needs its key there.
	const response = await fetch(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) }).catch(() => {
		throw new Error("the service could not be reached");
	});
	if (response.status === 404) {
		await response.body?.cancel();
		return null;
	}
	if (!response.ok) {
		await response.body?.cancel();
		const reasons: Record<number, string> = { 401: "the key was rejected", 403: "the key was rejected", 429: "the daily or per-minute limit was reached" };
		throw new Error(reasons[response.status] ?? `HTTP ${response.status}`);
	}
	return response.json<T>();
}

type Lookup = (add: (address: string, finding: Partial<Omit<Intel, "findings">> & { finding?: string }) => void) => Promise<void>;

/**
 * hostile: addresses Cloudflare blocked repeatedly. These go to every service.
 * visitors: busy addresses that were let in. These go only to your own service, because
 * most belong to ordinary people whose addresses should not be sent to third parties.
 */
export async function lookUp(settings: IntelSettings, hostile: string[], visitors: string[]): Promise<IntelResult> {
	const lookups: { name: string; run: Lookup }[] = [];

	if (settings.abuseIpDbKey) {
		lookups.push({
			name: "AbuseIPDB",
			run: (add) =>
				each(hostile, async (address) => {
					interface Check { data: { abuseConfidenceScore: number; totalReports: number; isp: string | null; isTor: boolean } }
					const body = await getJson<Check>(`https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=${encodeURIComponent(address)}`, {
						headers: { Key: settings.abuseIpDbKey, Accept: "application/json" },
					});
					if (!body) return;
					const { abuseConfidenceScore: score, totalReports: reports, isp, isTor } = body.data;
					add(address, {
						malicious: score >= MALICIOUS_SCORE,
						network: isp ?? "",
						finding: `AbuseIPDB ${score}% (${count.format(reports)} report${reports === 1 ? "" : "s"})${isTor ? ", Tor exit" : ""}`,
					});
				}),
		});
	}

	if (settings.shodanKey) {
		lookups.push({
			name: "Shodan",
			// Shodan allows one request a second, so these run one at a time.
			run: async (add) => {
				const failures: unknown[] = [];
				for (const [index, address] of hostile.entries()) {
					if (index > 0) await new Promise((resolve) => setTimeout(resolve, 1100));
					interface Host { org?: string; ports?: number[]; tags?: string[] }
					const host = await getJson<Host>(
						`https://api.shodan.io/shodan/host/${encodeURIComponent(address)}?minify=true&key=${encodeURIComponent(settings.shodanKey)}`,
					).catch((error: unknown) => void failures.push(error));
					// One failure can be bad luck. Three means the service or key is not working.
					if (failures.length === 3) break;
					if (!host) continue;
					const tags = (host.tags ?? []).filter((tag) => ["tor", "vpn", "proxy", "compromised", "malware", "c2", "scanner", "honeypot"].includes(tag));
					const ports = host.ports?.length ?? 0;
					add(address, {
						malicious: tags.some((tag) => ["compromised", "malware", "c2"].includes(tag)),
						network: host.org ?? "",
						finding: [`Shodan ${ports} open port${ports === 1 ? "" : "s"}`, ...tags].join(", "),
					});
				}
				if (failures.length > 0) throw failures[0];
			},
		});
	}

	const { custom } = settings;
	if (custom.url && custom.key) {
		const name = custom.name || "Threat intel";
		lookups.push({
			name,
			run: async (add) => {
				const observables = [...new Set([...hostile, ...visitors])].map((value) => ({ type: isIP(value) === 6 ? "ipv6" : "ipv4", value }));
				if (observables.length === 0) return;
				interface Reply {
					results: {
						input: string;
						reputation?: { classification: string; score: number | null } | null;
						network?: { as_org: string | null } | null;
					}[];
				}
				const reply = await getJson<Reply>(custom.url, {
					method: "POST",
					headers: { Authorization: `Bearer ${custom.key}`, "Content-Type": "application/json" },
					body: JSON.stringify({ observables, include: ["reputation", "network"] }),
				});
				if (!reply) throw new Error("HTTP 404");
				for (const { input, reputation, network } of reply.results) {
					const verdict = reputation?.classification ?? "unknown";
					add(input, {
						malicious: verdict === "malicious",
						network: network?.as_org ?? "",
						finding: verdict === "unknown" ? undefined : `${name} ${verdict}`,
					});
				}
			},
		});
	}

	const result: IntelResult = { services: lookups.map((lookup) => lookup.name), addresses: new Map(), problems: [] };
	const add: Parameters<Lookup>[0] = (address, { malicious = false, network = "", finding }) => {
		const intel = result.addresses.get(address) ?? { malicious: false, network: "", findings: [] };
		intel.malicious ||= malicious;
		intel.network ||= network;
		if (finding) intel.findings.push(finding);
		result.addresses.set(address, intel);
	};
	const outcomes = await Promise.allSettled(lookups.map((lookup) => lookup.run(add)));
	outcomes.forEach((outcome, index) => {
		if (outcome.status === "rejected") {
			const reason = outcome.reason instanceof Error ? outcome.reason.message : String(outcome.reason);
			result.problems.push(`Some or all ${lookups[index]!.name} lookups failed: ${reason}`);
		}
	});
	return result;
}

/** Runs every lookup, then reports the first failure, so one bad reply does not lose the rest. */
async function each(items: string[], run: (item: string) => Promise<void>): Promise<void> {
	const outcomes = await Promise.allSettled(items.map(run));
	const failed = outcomes.find((outcome) => outcome.status === "rejected");
	if (failed) throw failed.reason;
}
