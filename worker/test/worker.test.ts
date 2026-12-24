import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index.ts";

const FREE = "0feeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const NOW = new Date("2026-12-24T21:00:00Z");

type Reply = { status?: number; body: unknown };
let zones: { id: string; name: string; plan: { id: string } }[];
let replies: Record<string, (query: string) => Reply>;
let requests: { zone: string; query: string; variables: Record<string, string> }[];
let send: ReturnType<typeof vi.fn>;

const data = (zone: unknown): Reply => ({ body: { data: { viewer: { zones: [zone] } } } });
const problem = (message: string): Reply => ({ body: { data: null, errors: [{ message }] } });
const group = (count: number, dimensions: Record<string, string>) => ({ count, dimensions });
const event = (fields: Record<string, unknown> = {}) => ({
	action: "block",
	source: "firewallCustom",
	description: "Block scanners",
	ruleId: "r1",
	clientCountryName: "NZ",
	clientIp: "192.0.2.1",
	clientRequestHTTPHost: "www.free.example",
	sampleInterval: 1,
	...fields,
});

const paidZone = {
	current: [group(1200, { action: "block" }), group(30, { action: "managed_challenge" })],
	previous: [group(1000, { action: "block" })],
	rules: [group(1200, { source: "firewallManaged", description: "949110: Inbound Anomaly Score Exceeded", ruleId: "o" })],
	countries: [group(1230, { clientCountryName: "T1" })],
	addresses: [group(700, { clientIp: "198.51.100.7", clientCountryName: "T1" })],
	hosts: [group(1230, { clientRequestHTTPHost: "shop.example" })],
};

beforeEach(() => {
	zones = [
		{ id: "paid", name: "shop.example", plan: { id: "pro" } },
		{ id: "free", name: "free.example", plan: { id: FREE } },
	];
	replies = {
		paid: () => data(paidZone),
		free: () => data({ current: [event(), event({ sampleInterval: 10 })], previous: [] }),
	};
	requests = [];
	send = vi.fn(async () => ({ messageId: "1" }));
	vi.spyOn(console, "error").mockImplementation(() => {});
	vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
		expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
		if (url.includes("/zones?")) {
			const page = Number(new URL(url).searchParams.get("page"));
			// One zone per page, to exercise paging.
			return Response.json({ result: zones.slice(page - 1, page), result_info: { total_pages: zones.length } });
		}
		const { query, variables } = JSON.parse(String(init.body));
		requests.push({ zone: variables.zones[0], query, variables });
		const { status = 200, body } = replies[variables.zones[0]]!(query);
		return Response.json(body, { status });
	});
});
afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

type Overrides = Partial<Record<keyof Env, string>>;
const testEnv = (overrides: Overrides = {}) => ({ ...env, EMAIL: { send }, ...overrides }) as unknown as Env;
const runSchedule = (overrides?: Overrides) =>
	worker.scheduled({ scheduledTime: NOW.getTime(), cron: "", noRetry() {} } as ScheduledController, testEnv(overrides));
const request = (path: string, init: RequestInit = {}, address: string | null = "203.0.113.7", overrides?: Overrides) => {
	const headers = new Headers(init.headers);
	if (address !== null) headers.set("CF-Connecting-IP", address);
	return worker.fetch(new Request(`https://report.example${path}`, { ...init, headers }) as never, testEnv(overrides));
};
const sent = () => send.mock.calls[0]![0] as { to: string[]; from: { email: string }; subject: string; text: string; html: string };

describe("scheduled report", () => {
	it("combines paid and Free zones and compares with the previous period", async () => {
		await runSchedule();
		expect(sent().to).toEqual(["you@example.com"]);
		expect(sent().from.email).toBe("reports@example.com");
		// 1,200 paid, plus 11 on the Free zone once its sampled event is scaled up.
		expect(sent().subject).toBe("Cloudflare security report: 1,211 blocked (up 21%)");
		expect(sent().text).toContain("1,211 blocked and 30 challenged in the last 24 hours, across 2 zones.");
		for (const value of ["949110: Inbound Anomaly Score Exceeded", "Managed rules, shop.example", "198.51.100.7 (T1)", "Tor network", "New Zealand", "www.free.example"]) {
			expect(sent().text).toContain(value);
			expect(sent().html).toContain(value);
		}
	});

	it("reads two back-to-back periods ending 5 minutes before the scheduled time", async () => {
		await runSchedule();
		expect(requests[0]!.variables).toMatchObject({
			previousStart: "2026-12-22T20:55:00.000Z",
			previousEnd: "2026-12-23T20:55:00.000Z",
			start: "2026-12-23T20:55:00.000Z",
			end: "2026-12-24T20:55:00.000Z",
		});
	});

	it("uses the grouped dataset for paid zones only, and falls back when it is not available", async () => {
		await runSchedule();
		const grouped = (zone: string) => requests.filter((r) => r.zone === zone).map((r) => r.query.includes("AdaptiveGroups"));
		expect(grouped("paid")).toEqual([true]);
		expect(grouped("free")).toEqual([false]);

		requests = [];
		replies.paid = (query) => (query.includes("AdaptiveGroups") ? problem("zone 'x' does not have access to the path") : data({ current: [event()], previous: [] }));
		await runSchedule();
		expect(grouped("paid")).toEqual([true, false]);
	});

	it("asks only for blocked and challenged events", async () => {
		await runSchedule();
		for (const { query } of requests) {
			// Every use of a dataset carries the action filter.
			expect(query.match(/action_in: \["block"/g)?.length).toBe(query.match(/firewallEventsAdaptive/g)?.length);
		}
	});

	it("shares MAX_EVENTS between Free zones and both periods", async () => {
		zones.push({ id: "free2", name: "free2.example", plan: { id: FREE } });
		replies.free2 = replies.free!;
		await runSchedule({ MAX_EVENTS: "4000" });
		for (const { query } of requests.filter((r) => r.zone !== "paid")) expect(query.match(/limit: 1000,/g)).toHaveLength(2);
	});

	it("says so everywhere when a zone was only partly counted", async () => {
		const events = (count: number) => Array.from({ length: count }, () => event());
		replies.free = () => data({ current: events(100), previous: [] });
		await runSchedule({ MAX_EVENTS: "200" });
		expect(sent().subject).toBe("Cloudflare security report: at least 1,300 blocked");
		expect(sent().text).toContain("At least 1,300 blocked");
		expect(sent().text).toContain("- free.example: Blocked 100+, Change was 0");

		// Only the earlier period is partial, so today's figure is exact.
		send.mockClear();
		replies.free = () => data({ current: events(5), previous: events(100) });
		await runSchedule({ MAX_EVENTS: "200" });
		expect(sent().subject).toBe("Cloudflare security report: 1,205 blocked");
		expect(sent().text).toContain("- free.example: Blocked 5, Change was 100+");
	});

	it("shows a zone whose blocks dropped to nothing", async () => {
		replies.free = () => data({ current: [], previous: Array.from({ length: 50 }, () => event()) });
		await runSchedule();
		expect(sent().text).toContain("- free.example: Blocked 0, Change down 100%, Challenged 0");
	});

	it("gives the earlier count instead of a percentage when numbers are tiny", async () => {
		zones.shift();
		replies.free = () => data({ current: [event(), event(), event()], previous: [event()] });
		await runSchedule();
		expect(sent().subject).toBe("Cloudflare security report: 3 blocked");
		expect(sent().text).toContain("Blocked in the 24 hours before: 1.");
	});

	it("groups zones that failed for the same reason", async () => {
		zones.push({ id: "x", name: "x.example", plan: { id: FREE } }, { id: "y", name: "y.example", plan: { id: FREE } });
		replies.x = replies.y = () => problem("Too many subrequests by single Worker invocation.");
		await runSchedule();
		expect(sent().subject).toContain("2 zones not read");
		expect(sent().text).toContain("PROBLEM: x.example, y.example could not be read: the Workers Free plan can only read about 48 zones");
	});

	it("still sends the report when one zone cannot be read, and names it", async () => {
		replies.free = () => problem("rate limiter budget depleted");
		await runSchedule();
		expect(sent().subject).toContain("1 zone not read");
		expect(sent().text).toContain("PROBLEM: free.example could not be read: rate limiter budget depleted");
	});

	it("emails the reason and fails the run when no report can be made", async () => {
		replies.paid = replies.free = () => problem("Authentication error");
		await expect(runSchedule()).rejects.toThrow("Authentication error");
		expect(sent().subject).toBe("Cloudflare security report failed");
		expect(sent().text).toContain("Authentication error");
	});

	it("lists quiet zones instead of leaving them out", async () => {
		replies.free = () => data({ current: [], previous: [] });
		await runSchedule();
		expect(sent().text).toContain("Nothing blocked or challenged in either period: free.example.");
	});

	it("sends to several addresses", async () => {
		await runSchedule({ EMAIL_TO: "a@example.com, b@example.com" });
		expect(sent().to).toEqual(["a@example.com", "b@example.com"]);
	});

	it("escapes values that come from outside", async () => {
		replies.free = () => data({ current: [event({ description: '<img src=x onerror="alert(1)">' })], previous: [] });
		await runSchedule();
		expect(sent().html).not.toContain("<img");
		expect(sent().html).toContain("&#60;img");
	});
});

describe("web page", () => {
	it("turns away other addresses before calling any API", async () => {
		for (const address of [null, "", "nonsense", "203.0.113.8", "2001:db8::1"]) {
			for (const [path, method] of [["/", "GET"], ["/send", "POST"]] as const) {
				expect((await request(path, { method }, address)).status).toBe(403);
			}
		}
		expect(requests).toEqual([]);
		expect(send).not.toHaveBeenCalled();
	});

	it("accepts single addresses and ranges, IPv4 and IPv6", async () => {
		const status = async (address: string) =>
			(await request("/", {}, address, { ALLOWED_IPS: "203.0.113.7, 198.51.100.0/24, 2001:db8:1:2::/64" })).status;
		for (const address of ["203.0.113.7", "198.51.100.200", "2001:db8:1:2:aaaa::1"]) expect(await status(address)).toBe(200);
		for (const address of ["203.0.113.70", "198.51.101.1", "2001:db8:1:3::1"]) expect(await status(address)).toBe(403);
	});

	it("allows nobody when the list is empty", async () => {
		for (const ALLOWED_IPS of ["", " , "]) expect((await request("/", {}, "203.0.113.7", { ALLOWED_IPS })).status).toBe(403);
	});

	it("stays closed when an entry is mistyped", async () => {
		for (const entry of ["203.0.113.7/", "203.0.113.7/33", "203.0.113.7/-1", "203.0.113.7/24/8", "203.0.113", "example.com", "/0"]) {
			expect((await request("/", {}, "203.0.113.7", { ALLOWED_IPS: `203.0.113.7,${entry}` })).status).toBe(500);
		}
		expect(requests).toEqual([]);
	});

	it("shows a report without sending email", async () => {
		const response = await request("/");
		expect(response.status).toBe(200);
		expect(await response.text()).toContain("1,211 blocked");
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
