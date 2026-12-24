// Reads zones, traffic, rule matches and settings from the Cloudflare API.

const API = "https://api.cloudflare.com/client/v4";
const FREE_PLAN_ID = "0feeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
// The most rows Cloudflare returns for one query.
const PAGE_LIMIT = 10_000;
// Cloudflare refuses queries that cover too many zones and datasets at once.
const ZONES_PER_QUERY = 5;
const TIMEOUT_MS = 30_000;

const BLOCKED = ["block", "drop", "connection_close", "force_connection_close"];
const CHALLENGED = ["challenge", "jschallenge", "js_challenge", "managed_challenge"];
const STOPPED = JSON.stringify([...BLOCKED, ...CHALLENGED]);

// Files that hold secrets or internal details and should never be public. None of them
// is a web page, so a site that answers with HTML is showing its own page instead.
const SENSITIVE_PATHS = [
	"/.env", "/.env.local", "/.env.production", "/.git/config", "/.git/HEAD", "/.aws/credentials", "/.ssh/id_rsa", "/id_rsa",
	"/.DS_Store", "/.htpasswd", "/.vscode/sftp.json", "/wp-config.php.bak", "/backup.sql", "/dump.sql", "/docker-compose.yml",
	"/actuator/env",
];

export interface Zone {
	id: string;
	name: string;
	plan: { id: string };
	account: { id: string };
}

export interface Period {
	start: Date;
	end: Date;
}

export interface Totals {
	requests: number;
	blocked: number;
	challenged: number;
}

export interface Count {
	key: string;
	count: number;
}

export interface AddressCount extends Count {
	country: string;
}

export interface Traffic {
	current: Totals & { bytes: number };
	previous: Totals;
	/** Responses to permitted requests, by HTTP status. */
	statuses: { status: number; count: number }[];
	/** Server errors, by host and status. */
	errors: { host: string; status: number; count: number }[];
	/** Requests for sensitive files. "exposed" means the site answered with a file. */
	sensitive: { host: string; path: string; result: "exposed" | "refused" | "page" }[];
	permitted: { hosts: Count[]; addresses: AddressCount[]; countries: Count[] };
	stopped: { hosts: Count[]; countries: Count[] };
	/** Blocked only. Being challenged is common for ordinary visitors. */
	blockedAddresses: AddressCount[];
}

export interface RuleCount {
	rule: string;
	source: string;
	count: number;
}

export interface Insight {
	issue_class: string;
	issue_type: string;
	severity: string;
	subject: string;
	since: string;
	resolve_text?: string;
}

export const isFree = (zone: Zone) => zone.plan.id === FREE_PLAN_ID;

/** Without a time limit, one stalled request would stop the report and the failure email. */
async function request(token: string, path: string, init: RequestInit = {}): Promise<Response> {
	const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
	try {
		return await fetch(`${API}/${path}`, { ...init, headers, signal: AbortSignal.timeout(TIMEOUT_MS) });
	} catch (error) {
		if (error instanceof Error && error.name === "TimeoutError") throw new Error("Cloudflare did not answer in time");
		throw error;
	}
}

/** The token works but was not given a permission. Often a choice, so not treated as a failure. */
export class MissingPermission extends Error {}

async function get<T>(token: string, path: string, permission: string): Promise<T> {
	const response = await request(token, path);
	if (!response.ok) {
		await response.body?.cancel();
		if (response.status === 401 || response.status === 403) {
			throw new MissingPermission(`the API token does not have ${permission}`);
		}
		const hint = response.status < 500 ? ". Check that CF_API_TOKEN is valid" : "";
		throw new Error(`Cloudflare returned an error (HTTP ${response.status})${hint}`);
	}
	return response.json<T>();
}

export async function listZones(token: string): Promise<Zone[]> {
	const zones: Zone[] = [];
	for (let page = 1; ; page++) {
		const body = await get<{ result: Zone[]; result_info?: { total_pages?: number } }>(
			token,
			`zones?status=active&per_page=50&page=${page}`,
			"Zone: Read",
		);
		zones.push(...body.result);
		if (page >= (body.result_info?.total_pages ?? 1)) return zones;
	}
}

/** The zone's default encryption mode between Cloudflare and the origin server. */
export async function getSslMode(token: string, zone: Zone): Promise<string> {
	const body = await get<{ result: { value: string } }>(token, `zones/${zone.id}/settings/ssl`, "Zone Settings: Read");
	return body.result.value;
}

/** Open findings from Cloudflare Security Center. */
export async function listInsights(token: string, accountId: string): Promise<Insight[]> {
	const insights: Insight[] = [];
	const size = 1000;
	for (let page = 1; ; page++) {
		const { result } = await get<{ result: { issues?: Insight[] | null; count: number } }>(
			token,
			`accounts/${accountId}/security-center/insights?dismissed=false&per_page=${size}&page=${page}`,
			"Security Center Insights: Read, for both the account and its zones",
		);
		const issues = result.issues ?? [];
		insights.push(...issues);
		if (issues.length === 0 || insights.length >= result.count) return insights;
	}
}

export interface IpRule {
	id: string;
	mode: string;
	configuration: { target: string; value: string };
	notes?: string;
	paused?: boolean;
	scope?: { type: string };
	created_on: string;
	modified_on?: string;
}

/** Rules under IP Access Rules. The scope is "accounts/ID" or "zones/ID". */
export async function listIpRules(token: string, scope: string, permission: string): Promise<IpRule[]> {
	const rules: IpRule[] = [];
	for (let page = 1; ; page++) {
		const body = await get<{ result: IpRule[]; result_info?: { total_pages?: number } }>(
			token,
			`${scope}/firewall/access_rules/rules?per_page=1000&page=${page}`,
			permission,
		);
		rules.push(...body.result);
		if (page >= (body.result_info?.total_pages ?? 1)) return rules;
	}
}

export interface ZoneRule {
	id: string;
	ref?: string;
	description?: string;
	action: string;
	enabled?: boolean;
	expression?: string;
	ratelimit?: unknown;
	action_parameters?: unknown;
	last_updated: string;
}

/** A zone's own rules, by phase. Phases without any are left out. */
export async function getZoneRules(token: string, zoneId: string, phases: string[]): Promise<Map<string, ZoneRule[]>> {
	const permission = "Zone WAF: Read";
	interface Ruleset { id: string; kind: string; phase: string }
	const { result } = await get<{ result: Ruleset[] }>(token, `zones/${zoneId}/rulesets`, permission);
	// The list also has Cloudflare's own rulesets, which are the same for everyone.
	const own = result.filter(({ kind, phase }) => kind === "zone" && phases.includes(phase));
	const rules = await Promise.all(
		own.map(({ id }) => get<{ result: { rules?: ZoneRule[] } }>(token, `zones/${zoneId}/rulesets/${id}`, permission)),
	);
	return new Map(own.map(({ phase }, index) => [phase, rules[index]!.result.rules ?? []]));
}

// --- GraphQL ---------------------------------------------------------------

interface Group<D> {
	count: number;
	dimensions: D;
}

async function queryZones<T>(token: string, text: string, variables: Record<string, unknown>): Promise<T[]> {
	const response = await request(token, "graphql", { method: "POST", body: JSON.stringify({ query: text, variables }) });
	// Cloudflare reports most problems in the body, sometimes with HTTP 200.
	const body = await response
		.json<{ data?: { viewer?: { zones?: T[] } } | null; errors?: { message: string }[] | null }>()
		.catch(() => null);
	const problem = body?.errors?.[0]?.message;
	if (problem) throw new Error(problem);
	const zones = body?.data?.viewer?.zones;
	if (!response.ok || !zones?.length) throw new Error(`Cloudflare returned no data (HTTP ${response.status})`);
	return zones;
}

export function inBatches<T>(items: T[]): T[][] {
	const batches: T[][] = [];
	for (let i = 0; i < items.length; i += ZONES_PER_QUERY) batches.push(items.slice(i, i + ZONES_PER_QUERY));
	return batches;
}

const ids = (zones: Zone[]) => zones.map((zone) => zone.id);
const range = (period: Period) => ({ start: period.start.toISOString(), end: period.end.toISOString() });

// "eyeball" leaves out requests that Workers make to each other.
const CURRENT = 'datetime_geq: $start, datetime_lt: $end, requestSource: "eyeball"';
const PREVIOUS = 'datetime_geq: $previousStart, datetime_lt: $previousEnd, requestSource: "eyeball"';

const groups = (limit: number, dimensions: string, filter = "") =>
	`httpRequestsAdaptiveGroups(limit: ${limit}, orderBy: [count_DESC], filter: { ${CURRENT} ${filter} }) { count dimensions { ${dimensions} } }`;
const PERMITTED = `securityAction_notin: ${STOPPED}`;

const TRAFFIC_QUERY = `query ($zones: [String!], $start: Time!, $end: Time!, $previousStart: Time!, $previousEnd: Time!) {
	viewer { zones(filter: { zoneTag_in: $zones }) {
		zoneTag
		current: httpRequestsAdaptiveGroups(limit: 50, filter: { ${CURRENT} }) { count sum { edgeResponseBytes } dimensions { securityAction } }
		previous: httpRequestsAdaptiveGroups(limit: 50, filter: { ${PREVIOUS} }) { count dimensions { securityAction } }
		statuses: ${groups(100, "edgeResponseStatus", PERMITTED)}
		errors: ${groups(50, "clientRequestHTTPHost edgeResponseStatus", `${PERMITTED}, edgeResponseStatus_geq: 500`)}
		permittedHosts: ${groups(200, "clientRequestHTTPHost", PERMITTED)}
		permittedAddresses: ${groups(25, "clientIP clientCountryName", PERMITTED)}
		permittedCountries: ${groups(15, "clientCountryName", PERMITTED)}
		stoppedHosts: ${groups(15, "clientRequestHTTPHost", `securityAction_in: ${STOPPED}`)}
		stoppedCountries: ${groups(15, "clientCountryName", `securityAction_in: ${STOPPED}`)}
		blockedAddresses: ${groups(25, "clientIP clientCountryName", `securityAction_in: ${JSON.stringify(BLOCKED)}`)}
	} }
}`;

const SENSITIVE_QUERY = `query ($zones: [String!], $start: Time!, $end: Time!) {
	viewer { zones(filter: { zoneTag_in: $zones }) {
		zoneTag
		sensitive: ${groups(1000, "clientRequestHTTPHost clientRequestPath edgeResponseStatus edgeResponseContentTypeName", `${PERMITTED}, clientRequestPath_in: ${JSON.stringify(SENSITIVE_PATHS)}`)}
	} }
}`;

interface HostGroup { clientRequestHTTPHost: string }
interface AddressGroup { clientIP: string; clientCountryName: string }
interface CountryGroup { clientCountryName: string }
interface TrafficZone {
	zoneTag: string;
	current: (Group<{ securityAction: string }> & { sum: { edgeResponseBytes: number } })[];
	previous: Group<{ securityAction: string }>[];
	statuses: Group<{ edgeResponseStatus: number }>[];
	errors: Group<HostGroup & { edgeResponseStatus: number }>[];
	permittedHosts: Group<HostGroup>[];
	permittedAddresses: Group<AddressGroup>[];
	permittedCountries: Group<CountryGroup>[];
	stoppedHosts: Group<HostGroup>[];
	stoppedCountries: Group<CountryGroup>[];
	blockedAddresses: Group<AddressGroup>[];
}
interface SensitiveZone {
	zoneTag: string;
	sensitive: Group<HostGroup & { clientRequestPath: string; edgeResponseStatus: number; edgeResponseContentTypeName: string }>[];
}

/** Traffic for up to ZONES_PER_QUERY zones, keyed by zone ID. */
export async function getTraffic(token: string, zones: Zone[], current: Period, previous: Period): Promise<Map<string, Traffic>> {
	const variables = { zones: ids(zones), ...range(current) };
	const before = { previousStart: previous.start.toISOString(), previousEnd: previous.end.toISOString() };
	const [traffic, sensitive] = await Promise.all([
		queryZones<TrafficZone>(token, TRAFFIC_QUERY, { ...variables, ...before }),
		queryZones<SensitiveZone>(token, SENSITIVE_QUERY, variables),
	]);

	const totals = (rows: Group<{ securityAction: string }>[]) => {
		const result: Totals = { requests: 0, blocked: 0, challenged: 0 };
		for (const { count, dimensions } of rows) {
			result.requests += count;
			if (BLOCKED.includes(dimensions.securityAction)) result.blocked += count;
			else if (CHALLENGED.includes(dimensions.securityAction)) result.challenged += count;
		}
		return result;
	};
	const hosts = (rows: Group<HostGroup>[]) => rows.map((group) => ({ key: group.dimensions.clientRequestHTTPHost, count: group.count }));
	const countries = (rows: Group<CountryGroup>[]) => rows.map((group) => ({ key: group.dimensions.clientCountryName, count: group.count }));
	const addresses = (rows: Group<AddressGroup>[]) =>
		rows.map((group) => ({ key: group.dimensions.clientIP, country: group.dimensions.clientCountryName, count: group.count }));

	return new Map(
		traffic.map((zone) => [
			zone.zoneTag,
			{
				current: { ...totals(zone.current), bytes: zone.current.reduce((sum, group) => sum + group.sum.edgeResponseBytes, 0) },
				previous: totals(zone.previous),
				statuses: zone.statuses.map((group) => ({ status: group.dimensions.edgeResponseStatus, count: group.count })),
				errors: zone.errors.map(({ count, dimensions }) => ({
					host: dimensions.clientRequestHTTPHost,
					status: dimensions.edgeResponseStatus,
					count,
				})),
				sensitive: (sensitive.find((other) => other.zoneTag === zone.zoneTag)?.sensitive ?? []).map(({ dimensions }) => ({
					host: dimensions.clientRequestHTTPHost,
					path: dimensions.clientRequestPath,
					result:
						dimensions.edgeResponseStatus >= 400 ? "refused"
						: dimensions.edgeResponseStatus === 200 && dimensions.edgeResponseContentTypeName !== "html" ? "exposed"
						: "page",
				})),
				permitted: {
					hosts: hosts(zone.permittedHosts),
					addresses: addresses(zone.permittedAddresses),
					countries: countries(zone.permittedCountries),
				},
				stopped: {
					hosts: hosts(zone.stoppedHosts),
					countries: countries(zone.stoppedCountries),
				},
				blockedAddresses: addresses(zone.blockedAddresses),
			},
		]),
	);
}

/** How many requests from these addresses were permitted, and how many of those succeeded. */
export async function getPermittedFrom(
	token: string,
	zones: Zone[],
	period: Period,
	addresses: string[],
): Promise<Map<string, { permitted: number; succeeded: number }>> {
	const text = `query ($zones: [String!], $start: Time!, $end: Time!) {
		viewer { zones(filter: { zoneTag_in: $zones }) {
			from: ${groups(1000, "clientIP edgeResponseStatus", `${PERMITTED}, clientIP_in: ${JSON.stringify(addresses)}`)}
		} }
	}`;
	const result = new Map<string, { permitted: number; succeeded: number }>();
	for (const zone of await queryZones<{ from: Group<{ clientIP: string; edgeResponseStatus: number }>[] }>(token, text, { zones: ids(zones), ...range(period) })) {
		for (const { count, dimensions } of zone.from) {
			const entry = result.get(dimensions.clientIP) ?? { permitted: 0, succeeded: 0 };
			entry.permitted += count;
			if (dimensions.edgeResponseStatus >= 200 && dimensions.edgeResponseStatus < 300) entry.succeeded += count;
			result.set(dimensions.clientIP, entry);
		}
	}
	return result;
}

const RULE_FILTER = `datetime_geq: $start, datetime_lt: $end, action_in: ${STOPPED}`;
const RULE_VARIABLES = "($zones: [String!], $start: Time!, $end: Time!)";

const GROUPED_RULES_QUERY = `query ${RULE_VARIABLES} { viewer { zones(filter: { zoneTag_in: $zones }) {
	rules: firewallEventsAdaptiveGroups(limit: 25, orderBy: [count_DESC], filter: { ${RULE_FILTER} }) { count dimensions { source description ruleId } }
} } }`;
const rulesQuery = (limit: number) => `query ${RULE_VARIABLES} { viewer { zones(filter: { zoneTag_in: $zones }) {
	rules: firewallEventsAdaptive(limit: ${limit}, orderBy: [datetime_DESC], filter: { ${RULE_FILTER} }) { source description ruleId sampleInterval }
} } }`;

interface RuleFields { source: string; description: string; ruleId: string }
const ruleName = (fields: RuleFields) => fields.description || fields.ruleId || "Unnamed rule";

/**
 * The rules that blocked or challenged requests. Paid zones have ready-made counts.
 * Free zones do not, so up to eventLimit of their newest events are counted here.
 */
export async function getRules(token: string, zone: Zone, period: Period, eventLimit: number): Promise<{ rules: RuleCount[]; partial: boolean }> {
	const variables = { zones: [zone.id], ...range(period) };
	if (!isFree(zone)) {
		try {
			const [found] = await queryZones<{ rules: Group<RuleFields>[] }>(token, GROUPED_RULES_QUERY, variables);
			const rules = found!.rules.map((group) => ({ rule: ruleName(group.dimensions), source: group.dimensions.source, count: group.count }));
			return { rules, partial: false };
		} catch (error) {
			// Not every paid zone is entitled to the grouped dataset.
			if (!(error instanceof Error && error.message.includes("does not have access to the path"))) throw error;
		}
	}
	const limit = Math.min(eventLimit, PAGE_LIMIT);
	const [found] = await queryZones<{ rules: (RuleFields & { sampleInterval: number })[] }>(token, rulesQuery(limit), variables);
	const rules = new Map<string, RuleCount>();
	for (const event of found!.rules) {
		// When Cloudflare samples, one row stands for this many events.
		const count = Math.max(1, event.sampleInterval);
		const rule = ruleName(event);
		const key = `${event.source}\n${rule}`;
		const existing = rules.get(key);
		if (existing) existing.count += count;
		else rules.set(key, { rule, source: event.source, count });
	}
	return { rules: [...rules.values()], partial: found!.rules.length >= limit };
}
