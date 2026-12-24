// Combines every zone's events into one report.

import { add, getZoneEvents, isFree, listZones, type Period, type RuleCount, type Totals, type ZoneEvents } from "./cloudflare.ts";

const TOP = 10;
// Events take a few minutes to reach Cloudflare's analytics, so stop short of now.
const DELAY_MS = 5 * 60_000;

export interface ReportZone {
	name: string;
	current: Totals;
	previous: Totals;
}

export interface Report {
	period: Period;
	hours: number;
	/** Zones that were read, busiest first. */
	zones: ReportZone[];
	/** Zones that could not be read, grouped by reason. */
	failures: { reason: string; zones: string[] }[];
	current: Totals;
	previous: Totals;
	rules: (RuleCount & { zone: string })[];
	countries: [string, number][];
	addresses: [string, number][];
	hosts: [string, number][];
}

/**
 * maxEvents caps the events read one by one for Free zones, over all of them and both
 * periods. Going over the CPU time limit would end the run before any email is sent.
 */
export async function buildReport(token: string, hours: number, maxEvents: number, now: Date): Promise<Report> {
	const length = hours * 3_600_000;
	const end = new Date(now.getTime() - DELAY_MS);
	const period = { start: new Date(end.getTime() - length), end };
	const before = { start: new Date(end.getTime() - 2 * length), end: period.start };

	const zones = await listZones(token);
	if (zones.length === 0) throw new Error("The API token cannot see any zones. Check which zones it is allowed to read.");

	const freeZones = Math.max(1, zones.filter(isFree).length);
	const eventLimit = Math.max(1, Math.floor(maxEvents / (freeZones * 2)));
	const results = await Promise.allSettled(zones.map((zone) => getZoneEvents(token, zone, period, before, eventLimit)));

	const report: Report = {
		period,
		hours,
		zones: [],
		failures: [],
		current: { blocked: 0, challenged: 0, partial: false },
		previous: { blocked: 0, challenged: 0, partial: false },
		rules: [],
		countries: [],
		addresses: [],
		hosts: [],
	};
	const countries = new Map<string, number>();
	const addresses = new Map<string, number>();
	const hosts = new Map<string, number>();
	const failures = new Map<string, string[]>();

	results.forEach((result, index) => {
		const name = zones[index]!.name;
		if (result.status === "rejected") {
			const reason = result.reason instanceof Error ? result.reason.message : String(result.reason);
			failures.set(reason, [...(failures.get(reason) ?? []), name]);
			return;
		}
		const events: ZoneEvents = result.value;
		report.zones.push({ name, current: events.current, previous: events.previous });
		for (const period of ["current", "previous"] as const) {
			report[period].blocked += events[period].blocked;
			report[period].challenged += events[period].challenged;
			report[period].partial ||= events[period].partial;
		}
		for (const rule of events.rules) report.rules.push({ ...rule, zone: name });
		for (const [key, count] of events.countries) add(countries, key, count);
		for (const [key, count] of events.addresses) add(addresses, key, count);
		for (const [key, count] of events.hosts) add(hosts, key, count);
	});

	report.failures = [...failures].map(([reason, names]) => ({ reason, zones: names }));
	if (report.zones.length === 0) {
		throw new Error(`None of your ${zones.length} zones could be read. First error: ${report.failures[0]!.reason}`);
	}

	const busiest = (zone: ReportZone) => zone.current.blocked + zone.current.challenged;
	report.zones.sort((a, b) => busiest(b) - busiest(a) || a.name.localeCompare(b.name));
	report.rules = report.rules.sort((a, b) => b.count - a.count).slice(0, TOP);
	const top = (counts: Map<string, number>) => [...counts].sort((a, b) => b[1] - a[1]).slice(0, TOP);
	report.countries = top(countries);
	report.addresses = top(addresses);
	report.hosts = top(hosts);
	return report;
}
