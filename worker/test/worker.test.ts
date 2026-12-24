import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import README from "../README.md?raw";
import worker from "../src/index.ts";

const FREE = "0feeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const NOW = new Date("2026-12-24T21:00:00Z");
const OWN = "203.0.113.7";
const ATTACKER = "198.51.100.7";
const VISITOR = "192.0.2.50";
// Blocked a few times by a country rule, but otherwise ordinary.
const TRAVELLER = "192.0.2.99";

type Json = Record<string, unknown>;
const group = (count: number, dimensions: Json) => ({ count, dimensions });
const address = (count: number, clientIP: string, clientCountryName = "AU") => group(count, { clientIP, clientCountryName });
const host = (count: number, clientRequestHTTPHost: string) => group(count, { clientRequestHTTPHost });
const country = (count: number, clientCountryName: string) => group(count, { clientCountryName });

const quietZone = () => ({
	current: [{ ...group(100, { securityAction: "unknown" }), sum: { edgeResponseBytes: 5000 } }],
	previous: [group(100, { securityAction: "unknown" })],
	statuses: [group(100, { edgeResponseStatus: 200 })],
	errors: [] as Json[],
	permittedHosts: [host(100, "quiet.example")],
	permittedAddresses: [address(100, VISITOR)],
	permittedCountries: [country(100, "AU")],
	stoppedHosts: [] as Json[],
	stoppedCountries: [] as Json[],
	blockedAddresses: [] as Json[],
});
const busyZone = () => ({
	current: [
		{ ...group(8000, { securityAction: "unknown" }), sum: { edgeResponseBytes: 2_500_000_000 } },
		{ ...group(1200, { securityAction: "block" }), sum: { edgeResponseBytes: 0 } },
		{ ...group(30, { securityAction: "managed_challenge" }), sum: { edgeResponseBytes: 0 } },
	],
	previous: [group(8000, { securityAction: "unknown" }), group(1000, { securityAction: "block" })],
	statuses: [group(7000, { edgeResponseStatus: 200 }), group(900, { edgeResponseStatus: 404 }), group(100, { edgeResponseStatus: 525 })],
	errors: [group(90, { clientRequestHTTPHost: "app.shop.example", edgeResponseStatus: 525 }), group(30, { clientRequestHTTPHost: "ok.shop.example", edgeResponseStatus: 500 })],
	permittedHosts: [host(7000, "shop.example"), host(900, "ok.shop.example"), host(100, "app.shop.example")],
	permittedAddresses: [address(5000, OWN), address(3000, VISITOR)],
	permittedCountries: [country(8000, "AU")],
	stoppedHosts: [host(1230, "shop.example")],
	stoppedCountries: [country(1230, "T1")],
	blockedAddresses: [address(900, ATTACKER, "T1"), address(300, OWN), address(9, TRAVELLER, "NZ")],
});

let zones: Json[];
let traffic: Record<string, ReturnType<typeof busyZone>>;
let sensitive: Record<string, Json[]>;
let from: Json[];
let rules: (zone: string, query: string) => Json;
let ssl: Record<string, string>;
let insights: Json[];
let intel: Record<string, (request: { url: URL; init: RequestInit }) => Response>;
let refuse: RegExp | null;
let blocks: Json[];
let zoneBlocks: Record<string, Json[]>;
let zoneRules: Record<string, Json[]>;
let deletedNames: string[];
let calls: { url: string; query?: string; variables?: Json; body?: Json }[];
let send: ReturnType<typeof vi.fn>;

const insight = (issue_class: string, subject: string, severity = "Moderate", issue_type = "insecure_configuration", since = "2026-01-01T00:00:00Z") => ({
	issue_class, subject, severity, issue_type, since,
});
const problem = (message: string) => ({ data: null, errors: [{ message }] });
const abuse = (abuseConfidenceScore: number, totalReports = 2431) => () =>
	Response.json({ data: { abuseConfidenceScore, totalReports, isp: "Bad Hosting Ltd", isTor: false } });

beforeEach(async () => {
	for (const table of ["reports", "firewall_changes", "firewall_state"]) await env.HISTORY.exec(`DROP TABLE IF EXISTS ${table}`);
	zones = [
		{ id: "paid", name: "shop.example", plan: { id: "pro" }, account: { id: "acc" } },
		{ id: "free", name: "free.example", plan: { id: FREE }, account: { id: "acc" } },
	];
	traffic = { paid: busyZone(), free: quietZone() as never };
	sensitive = {};
	from = [
		group(40, { clientIP: ATTACKER, edgeResponseStatus: 200 }),
		group(60, { clientIP: ATTACKER, edgeResponseStatus: 404 }),
	];
	rules = (zone, query) =>
		query.includes("AdaptiveGroups")
			? { rules: [group(1200, { source: "firewallManaged", description: "949110: Inbound Anomaly Score Exceeded", ruleId: "o" })] }
			: { rules: [{ source: "firewallCustom", description: `Block scanners on ${zone}`, ruleId: "r", sampleInterval: 10 }] };
	ssl = { paid: "strict", free: "full" };
	insights = [];
	blocks = [];
	zoneBlocks = {};
	zoneRules = {};
	deletedNames = [];
	// By default every DNS name still has a record.
	intel = {
		"cloudflare-dns.com": ({ url }) => {
			const gone = deletedNames.includes(url.searchParams.get("name")!);
			return Response.json(gone ? { Status: 3 } : { Status: 3, Answer: [{ type: 5 }] });
		},
	};
	refuse = null;
	calls = [];
	send = vi.fn(async () => ({ messageId: "1" }));
	vi.spyOn(console, "error").mockImplementation(() => {});
	vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
		const url = new URL(input);
		const body = init.body ? JSON.parse(String(init.body)) : undefined;
		calls.push({ url: input, query: body?.query, variables: body?.variables, body });
		if (url.hostname !== "api.cloudflare.com") return intel[url.hostname]!({ url, init });

		expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
		if (refuse?.test(input + (body?.query ?? ""))) return Response.json({ errors: [{ message: "not permitted" }] }, { status: 403 });
		const page = Number(url.searchParams.get("page"));
		// One zone per page, to exercise paging.
		if (url.pathname.endsWith("/zones")) return Response.json({ result: zones.slice(page - 1, page), result_info: { total_pages: zones.length } });
		if (url.pathname.endsWith("/settings/ssl")) return Response.json({ result: { value: ssl[url.pathname.split("/").at(-3)!] } });
		if (url.pathname.endsWith("/access_rules/rules")) {
			const [scope, id] = url.pathname.split("/").slice(3);
			return Response.json({ result: scope === "zones" ? (zoneBlocks[id!] ?? []) : blocks, result_info: { total_pages: 1 } });
		}
		if (url.pathname.includes("/rulesets")) {
			const [zone, , ruleset] = url.pathname.split("/").slice(4);
			if (ruleset) return Response.json({ result: { rules: zoneRules[decodeURIComponent(ruleset)] } });
			const own = Object.keys(zoneRules).filter((key) => key.startsWith(`${zone} `)).map((key) => ({ id: encodeURIComponent(key), kind: "zone", phase: key.split(" ")[1] }));
			return Response.json({ result: [...own, { id: "cf", kind: "managed", phase: "http_request_firewall_managed" }, { id: "other", kind: "zone", phase: "http_config_settings" }] });
		}
		if (url.pathname.endsWith("/insights")) return Response.json({ result: { issues: page === 1 ? insights : [], count: insights.length } });

		const ids: string[] = body.variables.zones;
		const reply = (make: (id: string) => Json) => Response.json({ data: { viewer: { zones: ids.map((id) => ({ zoneTag: id, ...make(id) })) } } });
		if (body.query.includes("permittedHosts")) return reply((id) => traffic[id]!);
		if (body.query.includes("sensitive:")) return reply((id) => ({ sensitive: sensitive[id] ?? [] }));
		if (body.query.includes("from:")) return reply((id) => ({ from: id === "paid" ? from : [] }));
		const found = rules(ids[0]!, body.query);
		return "errors" in found ? Response.json(found) : reply(() => found);
	});
});
afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	vi.useRealTimers();
});

type Overrides = Partial<Record<keyof Env, string>>;
const testEnv = (overrides: Overrides = {}) => ({ ...env, EMAIL: { send }, ...overrides }) as unknown as Env;
const report = async (overrides?: Overrides) => {
	await worker.scheduled({ scheduledTime: NOW.getTime(), cron: "", noRetry() {} } as ScheduledController, testEnv(overrides));
	return send.mock.calls.at(-1)![0] as { to: string[]; from: { email: string }; subject: string; text: string; html: string };
};
const attention = (text: string) => text.slice(text.indexOf("NEEDS ATTENTION"), text.indexOf("ZONES"));
const request = (path: string, init: RequestInit = {}, ip: string | null = OWN, overrides?: Overrides) => {
	const headers = new Headers(init.headers);
	if (ip !== null) headers.set("CF-Connecting-IP", ip);
	return worker.fetch(new Request(`https://report.example${path}`, { ...init, headers }) as never, testEnv(overrides));
};

describe("traffic", () => {
	it("adds up requests, permitted, blocked and challenged across zones", async () => {
		const { text, html, subject, to, from } = await report();
		expect(to).toEqual(["you@example.com"]);
		expect(from.email).toBe("reports@example.com");
		expect(text).toContain("9,330 requests in the last 24 hours, across 2 zones. 8,100 were permitted (86.8%), 1,200 blocked and 30 challenged. 2.5 GB was served.");
		expect(text).toContain("Traffic is up 3% and blocks are up 20% on the 24 hours before.");
		expect(text).toContain("- shop.example: Requests 9,230, Permitted 8,000, Blocked 1,200\n  30 challenged, 120 server errors, blocks up 20%");
		expect(text).toContain("Answered normally (2xx): Requests 7,100, Share 87.7%");
		expect(subject).toContain("1,200 blocked (up 20%)");
		for (const value of ["Tor network", "Australia", "949110: Inbound Anomaly Score Exceeded", "Managed rules, on shop.example"]) {
			expect(text).toContain(value);
			expect(html).toContain(value);
		}
	});

	it("reads two back-to-back periods ending 5 minutes before the scheduled time", async () => {
		await report();
		expect(calls.find(({ query }) => query?.includes("permittedHosts"))!.variables).toMatchObject({
			previousStart: "2026-12-22T20:55:00.000Z",
			previousEnd: "2026-12-23T20:55:00.000Z",
			start: "2026-12-23T20:55:00.000Z",
			end: "2026-12-24T20:55:00.000Z",
		});
	});

	it("asks about no more than 5 zones at a time", async () => {
		zones = Array.from({ length: 12 }, (_, i) => ({ id: `z${i}`, name: `z${i}.example`, plan: { id: FREE }, account: { id: "acc" } }));
		traffic = Object.fromEntries(zones.map(({ id }) => [id, quietZone()])) as never;
		const { text } = await report();
		expect(calls.filter(({ query }) => query?.includes("permittedHosts")).map(({ variables }) => (variables!.zones as string[]).length)).toEqual([5, 5, 2]);
		expect(text).toContain("1,200 requests in the last 24 hours, across 12 zones");
	});

	it("labels your own addresses", async () => {
		expect((await report()).text).toContain(`- ${OWN} (AU): 5,000\n  Your network`);
	});
});

describe("needs attention", () => {
	it("says when nothing stands out", async () => {
		traffic.paid = quietZone() as never;
		const { text, subject } = await report();
		expect(attention(text)).toContain("Nothing stood out.");
		expect(subject).toBe("Cloudflare security report: 0 blocked");
	});

	it("raises unencrypted zones, with advice that is safe to follow", async () => {
		ssl = { paid: "flexible", free: "full" };
		const { text } = await report();
		expect(attention(text)).toContain("Traffic to your servers is not encrypted: shop.example.");
		expect(attention(text)).toContain("Install a Cloudflare Origin CA certificate on each server first");
		expect(attention(text)).not.toContain("free.example");
		expect(text).toContain("- Server certificates are not checked: Severity Low, Found 1");
	});

	it("raises sites by the share of requests that fail, not the count alone", async () => {
		const { text, subject } = await report();
		expect(attention(text)).toContain("1 site is failing: app.shop.example (90% of requests).");
		expect(text).toContain("- app.shop.example: Errors 90, Share 90%\n  Mostly 525: the TLS handshake with your server failed");
		expect(attention(text)).not.toContain("ok.shop.example");
		expect(subject).toContain("2 to check, 1,200 blocked");
	});

	describe("sensitive files", () => {
		const hit = (path: string, edgeResponseStatus = 200, edgeResponseContentTypeName = "unknown") =>
			group(2, { clientRequestHTTPHost: "site.example", clientRequestPath: path, edgeResponseStatus, edgeResponseContentTypeName });

		it("raises a file that was handed over", async () => {
			sensitive.free = [hit("/.env"), hit("/backup.sql", 404)];
			expect(attention((await report()).text)).toContain("site.example may be exposing /.env.");
		});

		it("raises a whole public project folder just as strongly", async () => {
			sensitive.free = [hit("/.env"), hit("/.git/config"), hit("/.git/HEAD"), hit("/dump.sql", 404)];
			expect(attention((await report()).text)).toContain("site.example may be exposing /.env, /.git/HEAD, /.git/config.");
		});

		it("still mentions a site that answers everything, in milder words", async () => {
			sensitive.free = [hit("/.env"), hit("/.git/config"), hit("/backup.sql")];
			expect(attention((await report()).text)).toContain("Either it gives every address the same reply, or its project folder is public.");
		});

		it("ignores single-page apps, which answer with a web page", async () => {
			sensitive.free = [hit("/.env", 200, "html"), hit("/.git/config", 200, "html")];
			expect((await report()).text).not.toContain("site.example");
		});
	});

	it("gives a group of findings its worst severity, and does not hide serious suggestions", async () => {
		insights = [
			insight("mixed_class", "minor.example", "Low"),
			insight("mixed_class", "major.example", "Critical"),
			insight("serious_suggestion", "s.example", "High", "configuration_suggestion"),
		];
		const { text } = await report();
		expect(attention(text)).toContain("Mixed class: major.example, minor.example.");
		expect(text).toContain("- Mixed class: Severity Critical, Found 2");
		expect(attention(text)).toContain("Serious suggestion: s.example.");
	});

	it("puts new problems first and dates the old ones", async () => {
		insights = [insight("cname_record_dangling", "old.example"), insight("access_policy_insecure", "new.example", "Critical", "exposed_infrastructure", "2026-12-24T10:00:00Z")];
		const { text, subject } = await report();
		const items = attention(text).split("\n- ").slice(1);
		expect(items[0]).toContain("New: Access policy lets anyone in: new.example.");
		expect(items.at(-1)).toContain("old.example.");
		expect(items.at(-1)).toContain("Open since 1 Jan 2026.");
		expect(subject).toContain("4 to check (1 new)");
	});

	it("explains Security Center findings, and leaves out product suggestions", async () => {
		insights = [
			insight("access_policy_insecure", "admin.example", "Critical", "exposed_infrastructure"),
			insight("cname_record_dangling", "old.example"),
			...["a", "b", "c", "d"].map((name) => insight("hsts_not_enabled", `${name}.example`)),
			insight("tls_version_old", "t.example", "Moderate", "compliance_violation", "2026-12-24T10:00:00Z"),
			insight("something_new", "n.example"),
			insight("argo_smart_routing_not_enabled", "shop.example", "Moderate", "configuration_suggestion"),
		];
		const { text } = await report();
		expect(attention(text)).toContain("Access policy lets anyone in: admin.example.");
		expect(attention(text)).toContain("DNS record points to something that no longer exists: old.example.");
		expect(attention(text)).toContain("New: Outdated TLS versions allowed (1). See Settings to fix.");
		expect(attention(text)).not.toContain("HSTS");
		expect(text).toContain("- HSTS is off: Severity Moderate, Found 4\n  Browsers can be tricked into using plain HTTP. Turn on HSTS. Affects a.example, b.example, c.example and 1 more.");
		expect(text).toContain("- Something new:");
		expect(text).not.toContain("rgo smart routing");
		expect(text).toContain("Another 1 item there are only suggestions.");
	});
});

describe("things you have already dealt with", () => {
	const block = (value: string, target = "ip", more: Json = {}) => ({ id: value, mode: "block", configuration: { target, value }, paused: false, created_on: "2026-12-24T03:00:00Z", ...more });

	it("does not suggest blocking an address or range that is already blocked", async () => {
		intel["api.abuseipdb.com"] = abuse(100);
		for (const rule of [block(ATTACKER), block("198.51.100.0/24", "ip_range")]) {
			blocks = [block("ZZ", "country"), rule];
			const { text } = await report({ ABUSEIPDB_API_KEY: "abuse-key" });
			expect(attention(text)).not.toContain(ATTACKER);
			expect(text).toContain(`- ${ATTACKER} (T1): Blocked 900, Let in 100, Succeeded 40\n  Blocked on all zones since 24 Dec 2026. Bad Hosting Ltd. AbuseIPDB 100%`);
		}
	});

	it("still suggests it when the block is paused or the list cannot be read", async () => {
		blocks = [block(ATTACKER, "ip", { paused: true })];
		expect(attention((await report()).text)).toContain(ATTACKER);
		blocks = [block(ATTACKER)];
		refuse = /access_rules/;
		zoneBlocks = {};
		const { text } = await report();
		expect(attention(text)).toContain(ATTACKER);
		expect(text).toContain("Your list of blocked addresses could not be read:");
	});

	it("recognises a block added to each zone when the token cannot read the account", async () => {
		refuse = /accounts\/acc\/firewall/;
		zoneBlocks = { paid: [block(ATTACKER)], free: [block(ATTACKER, "ip", { created_on: "2026-12-24T05:00:00Z" })] };
		let { text } = await report();
		expect(attention(text)).not.toContain(ATTACKER);
		expect(text).toContain("Blocked on all zones since 24 Dec 2026");
		expect(text).not.toContain("Your list of blocked addresses could not be read");

		// Blocked on one zone only, so it can still get in through the other.
		zoneBlocks = { paid: [block(ATTACKER)] };
		({ text } = await report());
		expect(attention(text)).toContain(ATTACKER);
	});

	it("drops a takeover warning once the DNS record is deleted, but not if the check fails", async () => {
		insights = [insight("cname_record_dangling", "deleted.example"), insight("cname_record_dangling", "still-there.example")];
		deletedNames = ["deleted.example"];
		const { text } = await report();
		expect(text).toContain("still-there.example");
		expect(text).not.toContain("deleted.example");

		intel["cloudflare-dns.com"] = () => new Response("", { status: 500 });
		expect((await report()).text).toContain("deleted.example");
	});
});

describe("threat intelligence", () => {
	const abuseOnly = { ABUSEIPDB_API_KEY: "abuse-key" };

	it("raises known-hostile addresses that also got in", async () => {
		intel["api.abuseipdb.com"] = abuse(100);
		const { text } = await report(abuseOnly);
		expect(attention(text)).toContain(`1 known-hostile address got 40 successful replies. Consider blocking: ${ATTACKER}.`);
		expect(text).toContain(`- ${ATTACKER} (T1): Blocked 900, Let in 100, Succeeded 40\n  Bad Hosting Ltd. AbuseIPDB 100% (2,431 reports)`);
		expect(text).toContain("Checked against AbuseIPDB.");
	});

	it("does not call an address hostile on weak evidence", async () => {
		intel["api.abuseipdb.com"] = abuse(20, 1);
		const { text } = await report(abuseOnly);
		expect(text).toContain("AbuseIPDB 20% (1 report)");
		expect(attention(text)).not.toContain("hostile");
		// It still got in after being blocked 900 times, so it is worth a look.
		expect(attention(text)).toContain(`1 address that was blocked repeatedly also got 40 successful replies, which may only be public pages: ${ATTACKER}.`);
	});

	it("never sends your own addresses or ordinary visitors to third parties", async () => {
		intel["api.abuseipdb.com"] = abuse(0);
		intel["api.shodan.io"] = () => Response.json({ org: "Example", ports: [22], tags: [] });
		await report({ ...abuseOnly, SHODAN_API_KEY: "shodan-key" });
		const sent = calls.filter(({ url }) => !url.includes("api.cloudflare.com")).map(({ url }) => url);
		expect(sent).toHaveLength(2);
		for (const url of sent) {
			expect(url).toContain(ATTACKER);
			expect(url).not.toContain(OWN);
			expect(url).not.toContain(VISITOR);
			expect(url).not.toContain(TRAVELLER);
		}
	});

	it("asks your own service about visitors too, and adds the hostile ones", async () => {
		intel["intel.example"] = ({ init }) => {
			expect(new Headers(init.headers).get("Authorization")).toBe("Bearer own-key");
			return Response.json({
				results: [
					{ input: ATTACKER, reputation: { classification: "suspicious", score: 40 }, network: { as_org: "AS Example" } },
					{ input: VISITOR, reputation: { classification: "malicious", score: 90 }, network: null },
				],
			});
		};
		from = [group(12, { clientIP: VISITOR, edgeResponseStatus: 200 })];
		const { text } = await report({ INTEL_NAME: "Our intel", INTEL_URL: "https://intel.example/lookup", INTEL_KEY: "own-key" });
		expect(calls.find(({ url }) => url.includes("intel.example"))!.body!.observables).toEqual([
			{ type: "ipv4", value: ATTACKER },
			{ type: "ipv4", value: VISITOR },
		]);
		expect(text).toContain("AS Example. Our intel suspicious");
		expect(text).toContain(`- ${VISITOR} (AU): Blocked 0, Let in 12, Succeeded 12\n  Our intel malicious`);
		expect(attention(text)).toContain(`Consider blocking: ${VISITOR}.`);
	});

	it("still sends the report when a service fails, and says so without showing the key", async () => {
		intel["api.abuseipdb.com"] = () => new Response("no", { status: 401 });
		intel["api.shodan.io"] = () => {
			throw new Error("connection lost for key=shodan-key");
		};
		const { text, html, subject } = await report({ ...abuseOnly, SHODAN_API_KEY: "shodan-key" });
		expect(text).toContain("Some or all AbuseIPDB lookups failed: the key was rejected");
		expect(text).toContain("Some or all Shodan lookups failed");
		expect(subject).toContain("some checks failed");
		expect(text + html).not.toContain("shodan-key");
	});

	it("works with no service set up", async () => {
		expect((await report()).text).toContain("No threat intelligence service is set up.");
	});
});

describe("rules", () => {
	it("uses grouped counts for paid zones only, and falls back when they are not available", async () => {
		const grouped = (zone: string) =>
			calls.filter(({ query, variables }) => query?.includes("firewallEvents") && (variables!.zones as string[])[0] === zone).map(({ query }) => query!.includes("AdaptiveGroups"));
		await report();
		expect(grouped("paid")).toEqual([true]);
		expect(grouped("free")).toEqual([false]);

		calls = [];
		const normal = rules;
		rules = (zone, query) => (query.includes("AdaptiveGroups") ? problem("zone 'x' does not have access to the path") : normal(zone, query));
		await report();
		expect(grouped("paid")).toEqual([true, false]);
	});

	it("shares MAX_EVENTS between Free zones, scales samples, and says when it ran out", async () => {
		zones.push({ id: "free2", name: "free2.example", plan: { id: FREE }, account: { id: "acc" } });
		traffic.free2 = quietZone() as never;
		rules = () => ({ rules: Array.from({ length: 50 }, () => ({ source: "firewallCustom", description: "Block scanners", ruleId: "r", sampleInterval: 10 })) });
		zones.shift();
		const { text } = await report({ MAX_EVENTS: "100" });
		for (const { query } of calls.filter(({ query }) => query?.includes("firewallEventsAdaptive("))) expect(query).toContain("limit: 50,");
		expect(text).toContain("- Block scanners: 1,000\n  Custom rules, on free.example, free2.example");
		expect(text).toContain("their newest events are counted here");
	});
});

describe("when something cannot be read", () => {
	it("names what was not checked when a permission is missing, and reports the rest", async () => {
		refuse = /settings\/ssl|insights/;
		const { text, subject } = await report();
		expect(text).toContain("9,330 requests");
		expect(text).toContain("Encryption mode could not be read: the API token does not have Zone Settings: Read (shop.example, free.example)");
		expect(text).toContain("Security Center could not be read: the API token does not have");
		// Leaving out a permission is a choice, so it does not raise the alarm every day.
		expect(subject).not.toContain("failed");
	});

	it("emails the reason and fails the run when there is no traffic data at all", async () => {
		refuse = /permittedHosts/;
		await expect(report()).rejects.toThrow("None of your 2 zones could be read");
		const email = send.mock.calls[0]![0];
		expect(email.subject).toBe("Cloudflare security report failed");
		expect(email.text).toContain("not permitted");
	});
});

describe("firewall changes in the email", () => {
	const DAY = 86_400_000;
	const ipRule = (id: string, value: string, more: Json = {}) => ({ id, mode: "block", configuration: { target: "ip", value }, notes: "Seen attacking.", paused: false, created_on: "2026-12-24T03:00:00Z", scope: { type: "zone" }, ...more });
	const custom = (more: Json = {}) => ({ id: "c1", ref: "c1", description: "Block scanners", action: "block", enabled: true, expression: 'http.request.headers["x-key"][0] ne "s3cret"', last_updated: "2026-11-01T00:00:00Z", ...more });
	const run = async (day: number) => {
		await worker.scheduled({ scheduledTime: NOW.getTime() + day * DAY, cron: "", noRetry() {} } as ScheduledController, testEnv());
		return send.mock.calls.at(-1)![0] as { subject: string; text: string; html: string };
	};
	const section = (text: string) => text.slice(text.indexOf("FIREWALL CHANGES"), text.indexOf("HOW PERMITTED"));
	beforeEach(() => {
		zoneRules = { "free http_request_firewall_custom": [custom()] };
	});

	it("lists changes from the report's period once, joining the same change on several zones", async () => {
		zoneBlocks = { paid: [ipRule("p", ATTACKER), ipRule("old", "198.51.100.1", { created_on: "2025-01-01T00:00:00Z" })], free: [ipRule("f", ATTACKER)] };
		const { text, html } = await run(0);
		expect(section(text)).toContain(`- Added: ${ATTACKER}: 24 Dec, 3:00 am\n  IP rule (block), on all zones. Seen attacking.`);
		// Older rules, and ones whose age is unknown, were not changed in this period.
		expect(section(text)).not.toContain("198.51.100.1:");
		expect(section(text)).not.toContain("Block scanners");
		expect(html).toContain("Firewall changes</h2>");

		expect(section((await run(1)).text)).toContain("No blocks or firewall rules were added, changed or removed.");
	});

	it("raises protection that was removed or turned off, without showing a rule's conditions", async () => {
		blocks = [ipRule("b1", ATTACKER, { scope: { type: "user" } }), ipRule("w1", "198.51.100.5", { mode: "whitelist", scope: { type: "user" } })];
		await run(0);
		blocks = [];
		zoneRules["free http_request_firewall_custom"] = [custom({ enabled: false, expression: 'http.request.headers["x-key"][0] ne "0ther"', last_updated: "2026-12-25T06:00:00Z" })];
		const { text, html, subject } = await run(1);
		expect(attention(text)).toContain(`New: Firewall protection was removed: ${ATTACKER}. Check that this was intended.`);
		expect(attention(text)).toContain("New: Firewall rules were turned off or no longer block: Block scanners.");
		// Removing an exception does not weaken anything.
		expect(attention(text)).not.toContain("198.51.100.5");
		expect(section(text)).toContain(`- Removed: ${ATTACKER}: 25 Dec, 8:55 pm\n  IP rule (block), on all zones`);
		expect(section(text)).toContain("- Changed: Block scanners: 25 Dec, 6:00 am\n  Custom rule (block), on free.example. Turned off. Edited: conditions");
		expect(section(text)).toContain("- Removed: 198.51.100.5");
		expect(subject).toMatch(/\(2 new\)/);
		for (const secret of ["s3cret", "0ther"]) expect(text + html).not.toContain(secret);
	});

	it("does not raise a block that was replaced by a wider one", async () => {
		zoneBlocks = { paid: [ipRule("p", ATTACKER)], free: [ipRule("f", ATTACKER)] };
		await run(0);
		zoneBlocks = {};
		blocks = [ipRule("b1", "198.51.100.0/24", { created_on: "2026-12-25T03:00:00Z", configuration: { target: "ip_range", value: "198.51.100.0/24" }, scope: { type: "user" } })];
		const { text } = await run(1);
		expect(attention(text)).not.toContain("protection was removed");
		expect(section(text)).toContain(`- Removed: ${ATTACKER}`);
		expect(section(text)).toContain("- Added: 198.51.100.0/24");
	});

	it("shows changes on the web page without using them up", async () => {
		blocks = [ipRule("b1", ATTACKER, { scope: { type: "user" } })];
		await run(0);
		blocks = [];
		vi.useFakeTimers({ now: NOW.getTime() + DAY / 2, toFake: ["Date"] });
		expect(await (await request("/")).text()).toContain(`Removed: ${ATTACKER}`);
		vi.useRealTimers();
		expect(section((await run(1)).text)).toContain(`Removed: ${ATTACKER}`);
	});

	it("still tells you about a change when the report that should have seen it could not", async () => {
		await run(0);
		blocks = [ipRule("b1", ATTACKER, { created_on: "2026-12-25T03:00:00Z", scope: { type: "user" } })];
		refuse = /access_rules/;
		expect(section((await run(1)).text)).not.toContain(ATTACKER);
		refuse = null;
		expect(section((await run(2)).text)).toContain(`Added: ${ATTACKER}: 25 Dec, 3:00 am`);
	});

	it("says nothing about changes when the firewall could not be read or compared", async () => {
		refuse = /access_rules|rulesets/;
		expect((await run(0)).text).not.toContain("FIREWALL CHANGES");
		refuse = null;
		const broken = { prepare: () => ({ bind() {} }), batch: async () => { throw new Error("database is full"); } };
		const { text, subject } = await report({ HISTORY: broken as never });
		expect(text).not.toContain("FIREWALL CHANGES");
		expect(text).toContain("Firewall changes could not be tracked: database is full");
		expect(subject).toContain("some checks failed");
	});

	it("keeps a long list short", async () => {
		blocks = Array.from({ length: 40 }, (_, i) => ipRule(`b${i}`, `198.51.100.${i + 100}`, { scope: { type: "user" } }));
		const { text } = await run(0);
		expect(section(text).match(/^- Added/gm)).toHaveLength(15);
		expect(section(text)).toContain("Another 25 changes are in the saved results.");
	});
});

describe("saved firewall changes", () => {
	type Row = Record<"at" | "zone" | "kind" | "change" | "name" | "before" | "after", string>;
	const DAY = 86_400_000;
	const ipRule = (id: string, value: string, more: Json = {}) => ({ id, mode: "block", configuration: { target: "ip", value }, notes: "why", paused: false, created_on: "2026-12-24T03:00:00Z", scope: { type: "user" }, ...more });
	const custom = (id: string, more: Json = {}) => ({ id, ref: id, description: "Block scanners", action: "block", enabled: true, expression: "ip.src eq 1.1.1.1", last_updated: "2026-11-01T00:00:00Z", ...more });
	const run = (day: number) => worker.scheduled({ scheduledTime: NOW.getTime() + day * DAY, cron: "", noRetry() {} } as ScheduledController, testEnv());
	const changes = async () =>
		(await env.HISTORY.prepare("SELECT * FROM firewall_changes ORDER BY rowid").all<Row>()).results.map(({ before, after, ...rest }) => ({
			...rest, before: before && JSON.parse(before), after: after && JSON.parse(after),
		}));
	beforeEach(() => {
		blocks = [ipRule("b1", ATTACKER)];
		zoneRules = { "free http_request_firewall_custom": [custom("c1")] };
	});

	it("records what is there at the start, with the date each block was really made", async () => {
		await run(0);
		expect(await changes()).toEqual([
			{ at: "2026-12-24T03:00:00.000Z", zone: "all zones", kind: "IP rule", change: "added", name: ATTACKER, before: null, after: { name: ATTACKER, action: "block", enabled: true, target: "ip", notes: "why" } },
			{ at: "2026-11-01T00:00:00.000Z", zone: "free.example", kind: "Custom rule", change: "existing", name: "Block scanners", before: null, after: { name: "Block scanners", action: "block", enabled: true, expression: "ip.src eq 1.1.1.1" } },
		]);
	});

	it("records additions, edits and removals, and nothing when nothing changed", async () => {
		await run(0);
		await run(1);
		expect(await changes()).toHaveLength(2);

		blocks = [ipRule("b2", "198.51.100.99", { created_on: "2026-12-26T01:00:00Z" })];
		zoneRules["free http_request_firewall_custom"] = [custom("c1", { enabled: false, last_updated: "2026-12-26T02:00:00Z" }), custom("c2", { description: "New rule", last_updated: "2026-12-26T03:00:00Z" })];
		await run(2);
		const found = (await changes()).slice(2);
		expect(found.map(({ at, change, name }) => [at, change, name])).toEqual([
			["2026-12-26T01:00:00.000Z", "added", "198.51.100.99"],
			["2026-12-26T02:00:00.000Z", "changed", "Block scanners"],
			["2026-12-26T03:00:00.000Z", "added", "New rule"],
			["2026-12-26T20:55:00.000Z", "removed", ATTACKER],
		]);
		expect([found[1]!.before.enabled, found[1]!.after.enabled]).toEqual([true, false]);
		expect(found[3]!.before.name).toBe(ATTACKER);
	});

	it("does not mistake something it could not read for a removal", async () => {
		await run(0);
		refuse = /access_rules|rulesets/;
		await run(1);
		refuse = null;
		await run(2);
		expect(await changes()).toHaveLength(2);
		// A rule deleted while it could not be read is still noticed afterwards.
		refuse = /access_rules/;
		blocks = [];
		await run(3);
		expect(await changes()).toHaveLength(2);
		refuse = null;
		await run(4);
		expect((await changes()).at(-1)).toMatchObject({ change: "removed", name: ATTACKER });
	});

	it("treats rules it can see for the first time as already there, not as new", async () => {
		refuse = /rulesets/;
		await run(0);
		expect((await changes()).map(({ kind }) => kind)).toEqual(["IP rule"]);
		refuse = null;
		await run(1);
		expect((await changes()).at(-1)).toMatchObject({ kind: "Custom rule", change: "existing" });
	});

	it("records blocks on single zones once, without repeating the account's rules", async () => {
		zoneBlocks = { free: [ipRule("b1", ATTACKER), ipRule("z1", "198.51.100.50", { scope: { type: "zone" } })] };
		await run(0);
		expect((await changes()).filter(({ kind }) => kind === "IP rule").map(({ zone, name }) => [zone, name])).toEqual([
			["all zones", ATTACKER],
			["free.example", "198.51.100.50"],
		]);
	});

	it("does not record anything for reports viewed by hand", async () => {
		await run(0);
		blocks = [];
		await request("/");
		expect(await changes()).toHaveLength(2);
	});

	it("names the missing permission once, not once for each kind of rule", async () => {
		refuse = /rulesets/;
		const { text } = await report();
		expect(text.match(/Firewall rules could not be read/g)).toHaveLength(1);
		expect(text).toContain("the API token does not have Zone WAF: Read (shop.example, free.example)");
	});
});

describe("saved results", () => {
	const saved = async () => (await env.HISTORY.prepare("SELECT * FROM reports ORDER BY period_end").all<Record<string, string | number>>()).results;

	it("keeps a scheduled report's totals and details", async () => {
		intel["api.abuseipdb.com"] = abuse(100);
		insights = [insight("hsts_not_enabled", "a.example")];
		await report({ ABUSEIPDB_API_KEY: "abuse-key" });
		const [row, ...others] = await saved();
		expect(others).toEqual([]);
		expect(row).toMatchObject({
			period_start: "2026-12-23T20:55:00.000Z",
			period_end: "2026-12-24T20:55:00.000Z",
			requests: 9330, permitted: 8100, blocked: 1200, challenged: 30, bytes: 2_500_005_000,
		});
		const data = JSON.parse(String(row!.data));
		expect(data.zones[0]).toEqual({ name: "shop.example", requests: 9230, blocked: 1200, challenged: 30, bytes: 2_500_000_000, serverErrors: 120 });
		expect(data.statusClasses).toEqual({ 2: 7100, 4: 900, 5: 100 });
		expect(data.attackers[0]).toMatchObject({ address: ATTACKER, country: "T1", blocked: 900, permitted: 100, succeeded: 40, malicious: true, network: "Bad Hosting Ltd" });
		expect(data.findings).toContainEqual({ title: "HSTS is off", severity: "Moderate", count: 1, subjects: ["a.example"], added: 0 });
		expect(data.failingSites[0]).toMatchObject({ host: "app.shop.example", status: 525, count: 90 });
	});

	it("does not keep ordinary visitors' addresses or any key", async () => {
		intel["api.abuseipdb.com"] = abuse(100);
		await report({ ABUSEIPDB_API_KEY: "abuse-key" });
		const everything = JSON.stringify(await saved());
		for (const value of [VISITOR, TRAVELLER, OWN, "abuse-key", "test-token"]) expect(everything).not.toContain(value);
	});

	it("counts a repeated run once, and adds a row for each day", async () => {
		await report();
		await report();
		expect(await saved()).toHaveLength(1);
		await worker.scheduled({ scheduledTime: NOW.getTime() + 86_400_000, cron: "", noRetry() {} } as ScheduledController, testEnv());
		expect(await saved()).toHaveLength(2);
	});

	it("does not save reports that were viewed or sent by hand", async () => {
		await report();
		await env.HISTORY.exec("DELETE FROM reports");
		await request("/");
		await request("/send", { method: "POST" });
		expect(await saved()).toEqual([]);
	});

	it("still sends the email when saving fails, and says so", async () => {
		const broken = { prepare: () => ({ bind() {} }), batch: async () => { throw new Error("database is full"); } };
		const { subject, text } = await report({ HISTORY: broken as never });
		expect(text).toContain("9,330 requests");
		expect(text).toContain("These results could not be saved for later: database is full");
		expect(subject).toContain("some checks failed");
	});

	it("can be added up with the queries in the README", async () => {
		blocks = [{ id: "b1", mode: "block", configuration: { target: "ip", value: ATTACKER }, notes: "why", created_on: "2026-12-24T03:00:00Z" }];
		await report();
		await worker.scheduled({ scheduledTime: NOW.getTime() + 86_400_000, cron: "", noRetry() {} } as ScheduledController, testEnv());
		const queries = [...README.matchAll(/```sql\n([\s\S]*?)```/g)].map(([, sql]) => sql!);
		expect(queries).toHaveLength(4);
		const [months, sites, attackers, firewall] = await Promise.all(queries.map(async (sql) => (await env.HISTORY.prepare(sql).all()).results));
		expect(months).toEqual([{ month: "2026-12", days: 2, requests: 18660, permitted: 16200, blocked: 2400 }]);
		expect(sites![0]).toMatchObject({ site: "shop.example", requests: 18460, blocked: 2400 });
		expect(attackers![0]).toMatchObject({ address: ATTACKER, days: 2, blocked: 1800, let_in: 200 });
		expect(firewall).toEqual([{ at: "2026-12-24T03:00:00.000Z", zone: "all zones", kind: "IP rule", change: "added", name: ATTACKER, notes: "why" }]);
	});
});

describe("email", () => {
	it("says whose report it is, so several can be told apart", async () => {
		const { subject, text, html } = await report({ REPORT_NAME: "Acme & Co" });
		expect(subject).toMatch(/^Cloudflare security report for Acme & Co: /);
		expect(text).toContain("CLOUDFLARE SECURITY REPORT FOR ACME & CO");
		expect(html).toContain("Cloudflare security report for Acme &#38; Co</h1>");
		refuse = /zones\?/;
		await expect(report({ REPORT_NAME: "Acme & Co" })).rejects.toThrow();
		expect(send.mock.calls.at(-1)![0].subject).toBe("Cloudflare security report for Acme & Co failed");
	});

	it("still arrives when Cloudflare's API stalls", async () => {
		vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
			expect(init.signal).toBeInstanceOf(AbortSignal);
			throw new DOMException("timed out", "TimeoutError");
		});
		await expect(report()).rejects.toThrow("Cloudflare did not answer in time");
		expect(send.mock.calls[0]![0].subject).toBe("Cloudflare security report failed");
	});

	it("escapes values that come from outside", async () => {
		rules = () => ({ rules: [group(5, { source: "x", description: '<img src=x onerror="alert(1)">', ruleId: "r" })] });
		zones.pop();
		const { html } = await report();
		expect(html).not.toContain("<img");
		expect(html).toContain("&#60;img");
	});

	it("stays under the size where Gmail cuts messages off, even when every table is full", async () => {
		const many = <T>(n: number, make: (i: number) => T) => Array.from({ length: n }, (_, i) => make(i));
		const long = (i: number) => `a-rather-long-subdomain-name-${i}.customer-portal.example.com.au`;
		zones = many(40, (i) => ({ id: `z${i}`, name: long(i), plan: { id: "pro" }, account: { id: "acc" } }));
		traffic = Object.fromEntries(zones.map(({ id }, z) => [id, {
			...busyZone(),
			errors: many(20, (i) => group(500, { clientRequestHTTPHost: long(z * 20 + i), edgeResponseStatus: 530 })),
			permittedHosts: many(15, (i) => host(500, long(i))),
			stoppedHosts: many(15, (i) => host(500, long(i))),
			permittedAddresses: many(25, (i) => address(500, `2001:db8:85a3:8d3:1319:8a2e:370:${1000 + i}`)),
			blockedAddresses: many(25, (i) => address(500, `2001:db8:85a3:8d3:1319:8a2e:371:${1000 + i}`)),
		}])) as never;
		insights = many(30, (c) => many(20, (i) => insight(`an_unusually_long_finding_name_number_${c}`, long(i)))).flat();
		intel["api.abuseipdb.com"] = abuse(100);
		const { html } = await report({ ABUSEIPDB_API_KEY: "k" });
		expect(new TextEncoder().encode(html).length).toBeLessThan(102_000);
	});

	it("sends to several addresses", async () => {
		expect((await report({ EMAIL_TO: "a@example.com, b@example.com, " })).to).toEqual(["a@example.com", "b@example.com"]);
	});
});

describe("web page", () => {
	it("turns away other addresses before calling any API", async () => {
		for (const ip of [null, "", "nonsense", "203.0.113.8", "2001:db8::1"]) {
			for (const [path, method] of [["/", "GET"], ["/send", "POST"]] as const) {
				expect((await request(path, { method }, ip)).status).toBe(403);
			}
		}
		expect(calls).toEqual([]);
		expect(send).not.toHaveBeenCalled();
	});

	it("accepts single addresses and ranges, IPv4 and IPv6", async () => {
		const status = async (ip: string) => (await request("/", {}, ip, { ALLOWED_IPS: "203.0.113.7, 198.51.100.0/24, 2001:db8:1:2::/64" })).status;
		for (const ip of ["203.0.113.7", "198.51.100.200", "2001:db8:1:2:aaaa::1"]) expect(await status(ip)).toBe(200);
		for (const ip of ["203.0.113.70", "198.51.101.1", "2001:db8:1:3::1"]) expect(await status(ip)).toBe(403);
	});

	it("allows nobody when the list is empty", async () => {
		for (const ALLOWED_IPS of ["", " , "]) expect((await request("/", {}, OWN, { ALLOWED_IPS })).status).toBe(403);
	});

	it("stays closed when an entry is mistyped", async () => {
		for (const entry of ["203.0.113.7/", "203.0.113.7/33", "203.0.113.7/-1", "203.0.113.7/24/8", "203.0.113", "example.com", "/0"]) {
			expect((await request("/", {}, OWN, { ALLOWED_IPS: `203.0.113.7,${entry}` })).status).toBe(500);
		}
		expect(calls).toEqual([]);
	});

	it("shows a report without sending email", async () => {
		const response = await request("/");
		expect(response.status).toBe(200);
		expect(await response.text()).toContain("9,330 requests");
		expect(send).not.toHaveBeenCalled();
	});

	it("sends email on request, but not when another site asks", async () => {
		expect((await request("/send", { method: "POST", headers: { Origin: "https://evil.example" } })).status).toBe(403);
		expect(send).not.toHaveBeenCalled();
		expect((await request("/send", { method: "POST", headers: { Origin: "https://report.example" } })).status).toBe(200);
		expect((await request("/send", { method: "POST" })).status).toBe(200);
		expect(send).toHaveBeenCalledTimes(2);
	});

	it("does not send on GET", async () => {
		expect((await request("/send")).status).toBe(404);
	});
});
