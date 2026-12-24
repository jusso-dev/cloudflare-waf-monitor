// Reads zones and firewall events from the Cloudflare API.

const API = "https://api.cloudflare.com/client/v4";
const FREE_PLAN_ID = "0feeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

// The most events Cloudflare returns for one query.
const PAGE_LIMIT = 10_000;

const BLOCKED = ["block", "drop", "connection_close", "force_connection_close"];
const CHALLENGED = ["challenge", "jschallenge", "js_challenge", "managed_challenge"];

export interface Zone {
	id: string;
	name: string;
	plan: { id: string };
}

export interface Period {
	start: Date;
	end: Date;
}

export interface Totals {
	blocked: number;
	challenged: number;
	/** True when there were more events than could be read, so the counts are too low. */
	partial: boolean;
}

export interface RuleCount {
	rule: string;
	source: string;
	count: number;
}

export interface ZoneEvents {
	current: Totals;
	previous: Totals;
	rules: RuleCount[];
	countries: Map<string, number>;
	addresses: Map<string, number>;
	hosts: Map<string, number>;
}

export async function listZones(token: string): Promise<Zone[]> {
	const zones: Zone[] = [];
	for (let page = 1; ; page++) {
		const response = await fetch(`${API}/zones?status=active&per_page=50&page=${page}`, {
			headers: { Authorization: `Bearer ${token}` },
		});
		if (!response.ok) {
			await response.body?.cancel();
			throw new Error(
				`Cloudflare would not list your zones (HTTP ${response.status}). Check that CF_API_TOKEN is valid and has Zone: Read.`,
			);
		}
		const body = await response.json<{ result: Zone[]; result_info?: { total_pages?: number } }>();
		zones.push(...body.result);
		if (page >= (body.result_info?.total_pages ?? 1)) return zones;
	}
}

export const isFree = (zone: Zone) => zone.plan.id === FREE_PLAN_ID;

/**
 * Reads one zone's blocked and challenged events. Paid zones have a dataset with
 * ready-made counts. Free zones do not, so up to eventLimit of their events are read
 * for each period and counted here.
 */
export async function getZoneEvents(
	token: string,
	zone: Zone,
	current: Period,
	previous: Period,
	eventLimit: number,
): Promise<ZoneEvents> {
	const variables = {
		zones: [zone.id],
		start: current.start.toISOString(),
		end: current.end.toISOString(),
		previousStart: previous.start.toISOString(),
		previousEnd: previous.end.toISOString(),
	};
	if (!isFree(zone)) {
		try {
			return fromGroups(await query<GroupedZone>(token, GROUPS_QUERY, variables));
		} catch (error) {
			// Not every paid zone is entitled to the grouped dataset.
			if (!(error instanceof Error && error.message.includes("does not have access to the path"))) throw error;
		}
	}
	const limit = Math.min(eventLimit, PAGE_LIMIT);
	return fromEvents(await query<RawZone>(token, eventsQuery(limit), variables), limit);
}

const VARIABLES = "($zones: [String!], $start: Time!, $end: Time!, $previousStart: Time!, $previousEnd: Time!)";
const ACTIONS = `action_in: ${JSON.stringify([...BLOCKED, ...CHALLENGED])}`;
const CURRENT = `datetime_geq: $start, datetime_lt: $end, ${ACTIONS}`;
const PREVIOUS = `datetime_geq: $previousStart, datetime_lt: $previousEnd, ${ACTIONS}`;

const topGroups = (dimensions: string) =>
	`firewallEventsAdaptiveGroups(limit: 25, orderBy: [count_DESC], filter: { ${CURRENT} }) { count dimensions { ${dimensions} } }`;

const GROUPS_QUERY = `query ${VARIABLES} {
	viewer { zones(filter: { zoneTag_in: $zones }) {
		current: firewallEventsAdaptiveGroups(limit: 100, filter: { ${CURRENT} }) { count dimensions { action } }
		previous: firewallEventsAdaptiveGroups(limit: 100, filter: { ${PREVIOUS} }) { count dimensions { action } }
		rules: ${topGroups("source description ruleId")}
		countries: ${topGroups("clientCountryName")}
		addresses: ${topGroups("clientIp clientCountryName")}
		hosts: ${topGroups("clientRequestHTTPHost")}
	} }
}`;

const eventsQuery = (limit: number) => `query ${VARIABLES} {
	viewer { zones(filter: { zoneTag_in: $zones }) {
		current: firewallEventsAdaptive(limit: ${limit}, orderBy: [datetime_DESC], filter: { ${CURRENT} }) {
			action source description ruleId clientCountryName clientIp clientRequestHTTPHost sampleInterval
		}
		previous: firewallEventsAdaptive(limit: ${limit}, orderBy: [datetime_DESC], filter: { ${PREVIOUS} }) { action sampleInterval }
	} }
}`;

interface EventFields {
	action: string;
	source: string;
	description: string;
	ruleId: string;
	clientCountryName: string;
	clientIp: string;
	clientRequestHTTPHost: string;
}
interface Group<K extends keyof EventFields> {
	count: number;
	dimensions: Pick<EventFields, K>;
}
interface GroupedZone {
	current: Group<"action">[];
	previous: Group<"action">[];
	rules: Group<"source" | "description" | "ruleId">[];
	countries: Group<"clientCountryName">[];
	addresses: Group<"clientIp" | "clientCountryName">[];
	hosts: Group<"clientRequestHTTPHost">[];
}
interface RawZone {
	current: (EventFields & { sampleInterval: number })[];
	previous: { action: string; sampleInterval: number }[];
}

async function query<T>(token: string, text: string, variables: Record<string, unknown>): Promise<T> {
	const response = await fetch(`${API}/graphql`, {
		method: "POST",
		headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
		body: JSON.stringify({ query: text, variables }),
	});
	// Cloudflare reports most problems in the body, sometimes with HTTP 200.
	const body = await response
		.json<{ data?: { viewer?: { zones?: T[] } } | null; errors?: { message: string }[] | null }>()
		.catch(() => null);
	const problem = body?.errors?.[0]?.message;
	if (problem) throw new Error(problem);
	const zone = body?.data?.viewer?.zones?.[0];
	if (!response.ok || !zone) throw new Error(`Cloudflare returned no data (HTTP ${response.status})`);
	return zone;
}

function addTo(totals: Totals, action: string, count: number) {
	totals[BLOCKED.includes(action.toLowerCase()) ? "blocked" : "challenged"] += count;
}

const ruleName = (event: { description: string; ruleId: string }) => event.description || event.ruleId || "Unnamed rule";
const addressName = (event: { clientIp: string; clientCountryName: string }) =>
	event.clientCountryName ? `${event.clientIp} (${event.clientCountryName})` : event.clientIp;

export function add(counts: Map<string, number>, key: string, count: number) {
	counts.set(key, (counts.get(key) ?? 0) + count);
}

function fromGroups(zone: GroupedZone): ZoneEvents {
	const totals = (groups: Group<"action">[]) => {
		const result: Totals = { blocked: 0, challenged: 0, partial: false };
		for (const group of groups) addTo(result, group.dimensions.action, group.count);
		return result;
	};
	const counts = <K extends keyof EventFields>(groups: Group<K>[], name: (fields: Pick<EventFields, K>) => string) => {
		const result = new Map<string, number>();
		for (const group of groups) add(result, name(group.dimensions), group.count);
		return result;
	};
	return {
		current: totals(zone.current),
		previous: totals(zone.previous),
		rules: zone.rules.map((group) => ({
			rule: ruleName(group.dimensions),
			source: group.dimensions.source,
			count: group.count,
		})),
		countries: counts(zone.countries, (fields) => fields.clientCountryName),
		addresses: counts(zone.addresses, addressName),
		hosts: counts(zone.hosts, (fields) => fields.clientRequestHTTPHost),
	};
}

function fromEvents(zone: RawZone, limit: number): ZoneEvents {
	const result: ZoneEvents = {
		current: { blocked: 0, challenged: 0, partial: zone.current.length >= limit },
		previous: { blocked: 0, challenged: 0, partial: zone.previous.length >= limit },
		rules: [],
		countries: new Map(),
		addresses: new Map(),
		hosts: new Map(),
	};
	const rules = new Map<string, RuleCount>();
	for (const event of zone.current) {
		// When Cloudflare samples, one row stands for this many events.
		const count = Math.max(1, event.sampleInterval);
		addTo(result.current, event.action, count);

		const rule = ruleName(event);
		const key = `${event.source}\n${rule}`;
		const existing = rules.get(key);
		if (existing) existing.count += count;
		else rules.set(key, { rule, source: event.source, count });
		add(result.countries, event.clientCountryName, count);
		add(result.addresses, addressName(event), count);
		add(result.hosts, event.clientRequestHTTPHost, count);
	}
	for (const event of zone.previous) addTo(result.previous, event.action, Math.max(1, event.sampleInterval));
	result.rules = [...rules.values()];
	return result;
}
