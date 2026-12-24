// Gathers everything the report shows, and works out what needs attention.

import { addressMatcher } from "./addresses.ts";
import {
	type AddressCount,
	type Count,
	getPermittedFrom,
	getRules,
	getSslMode,
	getTraffic,
	inBatches,
	type Insight,
	isFree,
	listInsights,
	listZones,
	MissingPermission,
	type Period,
	type RuleCount,
	type Totals,
	type Traffic,
	type Zone,
} from "./cloudflare.ts";
import { isDeleted } from "./dns.ts";
import { type Block, type Firewall, readFirewall } from "./firewall.ts";
import type { FirewallChange } from "./history.ts";
import { type Intel, type IntelSettings, lookUp } from "./intel.ts";
import { describeInsight, isSecurityFinding, severityRank } from "./insights.ts";

// Events take a few minutes to reach Cloudflare's analytics, so stop short of now.
const DELAY_MS = 5 * 60_000;
// How many of the most-blocked addresses to look up. Each costs one request per service.
const ATTACKERS = 15;
// Someone caught once by a country rule is not an attacker, and their address should not
// be sent to outside services.
const MIN_BLOCKS = 10;
// A site is failing when it returns at least this many server errors, and they make up
// at least this share of its permitted requests.
const MIN_SERVER_ERRORS = 20;
const MIN_ERROR_SHARE = 0.05;

export interface ReportSettings {
	token: string;
	hours: number;
	/** Most events to read one by one for Free zones, shared between all of them. */
	maxEvents: number;
	/** Says whether an address belongs to you, so it is labelled and never looked up. */
	isOwn: (address: string) => boolean;
	intel: IntelSettings;
}

export interface ReportZone {
	name: string;
	current: Totals & { bytes: number };
	previous: Totals;
	serverErrors: number;
}

export interface Attacker {
	address: string;
	country: string;
	blocked: number;
	permitted: number;
	succeeded: number;
	intel?: Intel;
	/** When it was blocked for every zone, if it has been. */
	blockedSince?: Date;
}

export interface FindingGroup {
	title: string;
	advice: string;
	/** The worst severity among the subjects. */
	severity: string;
	urgent: boolean;
	/** Most serious first. */
	subjects: string[];
	/** How many appeared during this report's period. */
	added: number;
	/** When the oldest one was found, if known. */
	since?: Date;
}

export interface AttentionItem {
	text: string;
	isNew?: boolean;
	openSince?: Date;
}

export interface FailingSite {
	host: string;
	/** The most common error. */
	status: number;
	count: number;
	/** Errors as a share of the site's permitted requests, from 0 to 1. */
	share: number;
}

export interface Report {
	period: Period;
	hours: number;
	/** What to look at first, most important first. */
	attention: AttentionItem[];
	/** Checks that failed, and why. */
	problems: string[];
	/** Checks the API token does not allow. */
	notPermitted: string[];
	/** Busiest first. */
	zones: ReportZone[];
	current: Totals & { bytes: number };
	previous: Totals;
	/** Permitted requests by HTTP status class, such as 2 for 200 to 299. */
	statusClasses: Map<number, number>;
	failingSites: FailingSite[];
	attackers: Attacker[];
	intelServices: string[];
	findings: FindingGroup[];
	/** Security Center items that are suggestions rather than problems. */
	suggestions: number;
	rules: (RuleCount & { zones: string[] })[];
	rulesPartial: boolean;
	permitted: { hosts: Count[]; addresses: (AddressCount & { own: boolean })[]; countries: Count[] };
	stopped: { hosts: Count[]; countries: Count[] };
	/** The firewall as it is now. */
	firewall: Firewall;
	/** Newest first. Missing when there was nothing to compare with. */
	firewallChanges?: FirewallChange[];
}

export async function buildReport(settings: ReportSettings, now: Date): Promise<Report> {
	const { token, hours } = settings;
	const length = hours * 3_600_000;
	const end = new Date(now.getTime() - DELAY_MS);
	const period = { start: new Date(end.getTime() - length), end };
	const before = { start: new Date(end.getTime() - 2 * length), end: period.start };

	const zones = await listZones(token);
	if (zones.length === 0) throw new Error("The API token cannot see any zones. Check which zones it is allowed to read.");
	const batches = inBatches(zones);
	const accounts = [...new Set(zones.map((zone) => zone.account.id))];
	const eventLimit = Math.max(1, Math.floor(settings.maxEvents / Math.max(1, zones.filter(isFree).length)));

	const problems = new Problems();
	const [traffic, rules, sslModes, insights, firewalls] = await Promise.all([
		Promise.allSettled(batches.map((batch) => getTraffic(token, batch, period, before))),
		Promise.allSettled(zones.map((zone) => getRules(token, zone, period, eventLimit))),
		Promise.allSettled(zones.map((zone) => getSslMode(token, zone))),
		Promise.allSettled(accounts.map((account) => listInsights(token, account))),
		Promise.all(
			accounts.map((account) =>
				readFirewall(
					token,
					account,
					zones.filter((zone) => zone.account.id === account),
					(what, reason, zone) => problems.add(what, reason, zone),
				),
			),
		),
	]);

	const byZone = new Map<string, Traffic>();
	traffic.forEach((result, index) => {
		if (result.status === "fulfilled") for (const [id, value] of result.value) byZone.set(id, value);
		else for (const zone of batches[index]!) problems.add("Traffic", result.reason, zone.name);
	});
	if (byZone.size === 0) throw new Error(`None of your ${zones.length} zones could be read. ${problems.list()[0] ?? ""}`);

	const seen = zones.flatMap((zone) => (byZone.has(zone.id) ? [{ zone, traffic: byZone.get(zone.id)! }] : []));
	const combine = <T extends Count>(pick: (traffic: Traffic) => T[]) => merge(seen.flatMap(({ traffic }) => pick(traffic)));
	const sum = (pick: (traffic: Traffic) => number) => seen.reduce((total, { traffic }) => total + pick(traffic), 0);

	const blocked = combine((t) => t.blockedAddresses).filter(({ key }) => !settings.isOwn(key));
	const visitors = combine((t) => t.permitted.addresses);
	const alreadyBlocked = firewalls.flatMap(({ blocks }) => blocks);
	const { attackers, services } = await investigate(settings, batches, period, blocked, visitors, alreadyBlocked, problems);

	const statusClasses = new Map<number, number>();
	for (const { status, count } of seen.flatMap(({ traffic }) => traffic.statuses)) {
		const statusClass = Math.floor(status / 100);
		statusClasses.set(statusClass, (statusClasses.get(statusClass) ?? 0) + count);
	}

	const found = settled(rules, (reason, index) => problems.add("Rules", reason, zones[index]!.name));
	const modes = settled(sslModes, (reason, index) => problems.add("Encryption mode", reason, zones[index]!.name));
	const issues = await withoutDeletedRecords(
		settled(insights, (reason) => problems.add("Security Center", reason)).flatMap(({ value }) => value),
	);
	const inMode = (...wanted: string[]) => modes.filter(({ value }) => wanted.includes(value)).map(({ index }) => zones[index]!.name);
	const findings = groupFindings(issues, period.start, { unencrypted: inMode("flexible", "off"), unchecked: inMode("full") });
	const hosts = combine((t) => t.permitted.hosts);
	const failingSites = findFailingSites(seen.flatMap(({ traffic }) => traffic.errors), hosts);

	return {
		period,
		hours,
		attention: whatNeedsAttention({
			findings,
			attackers,
			failingSites,
			sensitive: seen.flatMap(({ traffic }) => traffic.sensitive),
		}),
		problems: problems.list(),
		notPermitted: problems.notPermitted(),
		zones: seen
			.map(({ zone, traffic }) => ({
				name: zone.name,
				current: traffic.current,
				previous: traffic.previous,
				serverErrors: traffic.errors.reduce((total, { count }) => total + count, 0),
			}))
			.sort((a, b) => b.current.requests - a.current.requests || a.name.localeCompare(b.name)),
		current: {
			requests: sum((t) => t.current.requests),
			blocked: sum((t) => t.current.blocked),
			challenged: sum((t) => t.current.challenged),
			bytes: sum((t) => t.current.bytes),
		},
		previous: {
			requests: sum((t) => t.previous.requests),
			blocked: sum((t) => t.previous.blocked),
			challenged: sum((t) => t.previous.challenged),
		},
		statusClasses,
		failingSites,
		attackers,
		intelServices: services,
		findings,
		suggestions: issues.filter((issue) => !isSecurityFinding(issue)).length,
		rules: mergeRules(found.map(({ value, index }) => ({ zone: zones[index]!.name, rules: value.rules }))).slice(0, 10),
		rulesPartial: found.some(({ value }) => value.partial),
		permitted: {
			hosts: hosts.slice(0, 8),
			addresses: visitors.slice(0, 8).map((visitor) => ({ ...visitor, own: settings.isOwn(visitor.key) })),
			countries: combine((t) => t.permitted.countries).slice(0, 6),
		},
		stopped: {
			hosts: combine((t) => t.stopped.hosts).slice(0, 8),
			countries: combine((t) => t.stopped.countries).slice(0, 6),
		},
		firewall: {
			rules: firewalls.flatMap(({ rules }) => rules),
			scopes: firewalls.flatMap(({ scopes }) => scopes),
			blocks: alreadyBlocked,
		},
	};
}

/** Looks up the most-blocked addresses and finds out which of their requests got in. */
async function investigate(
	settings: ReportSettings,
	batches: Zone[][],
	period: Period,
	blocked: AddressCount[],
	visitors: AddressCount[],
	alreadyBlocked: Block[],
	problems: Problems,
): Promise<{ attackers: Attacker[]; services: string[] }> {
	const top = blocked.filter(({ count }) => count >= MIN_BLOCKS).slice(0, ATTACKERS);
	const unknownVisitors = visitors.filter(({ key }) => !settings.isOwn(key)).slice(0, 100);
	const intel = await lookUp(settings.intel, top.map(({ key }) => key), unknownVisitors.map(({ key }) => key));
	for (const problem of intel.problems) problems.add(problem);

	const attackers: Attacker[] = top.map(({ key, country, count }) => ({ address: key, country, blocked: count, permitted: 0, succeeded: 0 }));
	// Visitors that were rarely or never blocked, but that your own service knows are hostile.
	for (const { key, country } of unknownVisitors) {
		if (intel.addresses.get(key)?.malicious && !top.some((other) => other.key === key)) {
			const count = blocked.find((other) => other.key === key)?.count ?? 0;
			attackers.push({ address: key, country, blocked: count, permitted: 0, succeeded: 0 });
		}
	}
	if (attackers.length === 0) return { attackers, services: intel.services };

	const addresses = attackers.map(({ address }) => address);
	const permitted = await Promise.allSettled(batches.map((batch) => getPermittedFrom(settings.token, batch, period, addresses)));
	for (const { value } of settled(permitted, (reason, index) => {
		for (const zone of batches[index]!) problems.add("Requests let in from blocked addresses", reason, zone.name);
	})) {
		for (const attacker of attackers) {
			attacker.permitted += value.get(attacker.address)?.permitted ?? 0;
			attacker.succeeded += value.get(attacker.address)?.succeeded ?? 0;
		}
	}
	for (const attacker of attackers) {
		attacker.intel = intel.addresses.get(attacker.address);
		attacker.blockedSince = alreadyBlocked.find(({ value }) => addressMatcher(value)(attacker.address))?.since;
	}
	// The ones that got answers and have not been dealt with matter most.
	attackers.sort((a, b) => Number(!!a.blockedSince) - Number(!!b.blockedSince) || b.succeeded - a.succeeded || b.blocked - a.blocked);
	return { attackers, services: intel.services };
}

const number = new Intl.NumberFormat("en-AU");

/** New problems come first and long-standing ones last, so the list does not look the same every day. */
function whatNeedsAttention(found: {
	findings: FindingGroup[];
	attackers: Attacker[];
	failingSites: FailingSite[];
	sensitive: Traffic["sensitive"];
}): AttentionItem[] {
	const urgent = found.findings.filter((finding) => finding.urgent);
	const describe = ({ title, subjects, advice }: FindingGroup) => `${title}: ${some(subjects)}. ${advice}`;

	const items: AttentionItem[] = exposedFiles(found.sensitive).map((text) => ({ text }));
	for (const finding of urgent.filter(({ added }) => added > 0)) items.push({ text: describe(finding), isNew: true });

	const answered = found.attackers.filter(({ succeeded, blockedSince }) => succeeded > 0 && !blockedSince);
	const hostile = answered.filter(({ intel }) => intel?.malicious);
	const others = answered.filter(({ intel }) => !intel?.malicious);
	const total = (attackers: Attacker[]) => number.format(attackers.reduce((sum, { succeeded }) => sum + succeeded, 0));
	const list = (attackers: Attacker[]) => some(attackers.map(({ address }) => address), 5);
	if (hostile.length > 0) {
		const who = hostile.length === 1 ? "1 known-hostile address" : `${hostile.length} known-hostile addresses`;
		items.push({ text: `${who} got ${total(hostile)} successful replies. Consider blocking: ${list(hostile)}.` });
	}
	if (others.length > 0) {
		const who = others.length === 1 ? "1 address that was blocked repeatedly" : `${others.length} addresses that were blocked repeatedly`;
		items.push({ text: `${who} also got ${total(others)} successful replies, which may only be public pages: ${list(others)}.` });
	}

	if (found.failingSites.length > 0) {
		const sites = found.failingSites.map(({ host, share }) => `${host} (${Math.round(share * 100)}% of requests)`);
		items.push({ text: `${sites.length === 1 ? "1 site is" : `${sites.length} sites are`} failing: ${some(sites)}.` });
	}
	const added = found.findings.filter(({ urgent, added }) => !urgent && added > 0);
	if (added.length > 0) {
		items.push({ text: `${added.map(({ title, added }) => `${title} (${added})`).join(", ")}. See Settings to fix.`, isNew: true });
	}
	for (const finding of urgent.filter(({ added }) => added === 0)) items.push({ text: describe(finding), openSince: finding.since });
	return items;
}

/** Adds the firewall changes, and raises any that leave the sites less protected. */
export function addFirewallChanges(report: Report, changes: FirewallChange[]): void {
	report.firewallChanges = changes;
	const names = (weaker: FirewallChange[]) => some([...new Set(weaker.map(({ name }) => name))], 5);
	const protects = (rule?: { action: string; enabled: boolean }) => !!rule?.enabled && !["whitelist", "skip", "log"].includes(rule.action);
	// A block can be replaced by a wider one, such as a range or a rule for the whole account.
	const stillBlocked = (address: string) => report.firewall.blocks.some(({ value }) => value === address || addressMatcher(value)(address));
	const removed = changes.filter(({ change, before, name }) => change === "removed" && protects(before) && !stillBlocked(name));
	const weakened = changes.filter(({ change, before, after }) => change === "changed" && protects(before) && !protects(after));
	const items: string[] = [];
	if (removed.length > 0) items.push(`Firewall protection was removed: ${names(removed)}. Check that this was intended.`);
	if (weakened.length > 0) items.push(`Firewall rules were turned off or no longer block: ${names(weakened)}. Check that this was intended.`);
	report.attention.unshift(...items.map((text) => ({ text, isNew: true })));
}

/** "a, b, c and 4 more" */
export function some(names: string[], limit = 3): string {
	const extra = names.length - limit;
	return names.slice(0, limit).join(", ") + (extra > 0 ? ` and ${extra} more` : "");
}

/**
 * Sites that answered a request for a sensitive file with a file. Some sites give the
 * same answer to every address, so one that refuses other sensitive paths is stronger
 * evidence, but the rest are still mentioned.
 */
function exposedFiles(hits: Traffic["sensitive"]): string[] {
	const sites = new Map<string, { paths: Set<string>; refuses: boolean }>();
	for (const { host, path, result } of hits) {
		const site = sites.get(host) ?? { paths: new Set(), refuses: false };
		if (result === "exposed") site.paths.add(path);
		if (result === "refused") site.refuses = true;
		sites.set(host, site);
	}
	return [...sites]
		.filter(([, { paths }]) => paths.size > 0)
		.map(([host, { paths, refuses }]) => {
			const files = some([...paths].sort(), 4);
			return refuses || paths.size < 3
				? `${host} may be exposing ${files}. It answered with a file, not a web page. Check it now, and replace any secrets it contains.`
				: `${host} answered requests for ${files}. Either it gives every address the same reply, or its project folder is public. Open one of them to find out.`;
		});
}

/** One row per site, with its most common error, worst first. */
function findFailingSites(errors: Traffic["errors"], hosts: Count[]): FailingSite[] {
	const sites = new Map<string, FailingSite & { most: number }>();
	for (const { host, status, count } of errors) {
		const site = sites.get(host) ?? { host, status, count: 0, share: 0, most: 0 };
		site.count += count;
		if (count > site.most) Object.assign(site, { status, most: count });
		sites.set(host, site);
	}
	for (const site of sites.values()) {
		// Sampling can make the parts add up to slightly more than the whole.
		site.share = Math.min(1, site.count / Math.max(site.count, hosts.find(({ key }) => key === site.host)?.count ?? 0));
	}
	return [...sites.values()]
		.filter(({ count, share }) => count >= MIN_SERVER_ERRORS && share >= MIN_ERROR_SHARE)
		.sort((a, b) => b.share - a.share || b.count - a.count);
}

/** Drops warnings about DNS records that have since been deleted. */
async function withoutDeletedRecords(insights: Insight[]): Promise<Insight[]> {
	const deleted = await Promise.all(insights.map((insight) => insight.issue_class.endsWith("_dangling") && isDeleted(insight.subject)));
	return insights.filter((_, index) => !deleted[index]);
}

function groupFindings(insights: Insight[], start: Date, encryption: { unencrypted: string[]; unchecked: string[] }): FindingGroup[] {
	const groups = new Map<string, FindingGroup>();
	// Sorted so that each group takes the severity of its worst member.
	for (const insight of insights.filter(isSecurityFinding).sort((a, b) => severityRank(a.severity) - severityRank(b.severity))) {
		const group = groups.get(insight.issue_class) ?? { ...describeInsight(insight), severity: insight.severity, subjects: [], added: 0 };
		const since = new Date(insight.since);
		group.subjects.push(insight.subject);
		if (since >= start) group.added++;
		if (!group.since || since < group.since) group.since = since;
		groups.set(insight.issue_class, group);
	}
	const found = [...groups.values()];
	if (encryption.unencrypted.length > 0) {
		found.push({
			title: "Traffic to your servers is not encrypted",
			advice: "The zone's SSL/TLS mode is Flexible or Off. Install a Cloudflare Origin CA certificate on each server first, then change the mode to Full (strict). Changing it first would take sites offline.",
			severity: "High",
			urgent: true,
			subjects: encryption.unencrypted,
			added: 0,
		});
	}
	if (encryption.unchecked.length > 0) {
		found.push({
			title: "Server certificates are not checked",
			advice: "In Full mode, Cloudflare accepts any certificate from your server. Once each server has a valid one, use Full (strict).",
			severity: "Low",
			urgent: false,
			subjects: encryption.unchecked,
			added: 0,
		});
	}
	return found.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || b.subjects.length - a.subjects.length);
}

/** Adds up each rule across zones, so an attack on several zones stands out. */
function mergeRules(found: { zone: string; rules: RuleCount[] }[]): Report["rules"] {
	const merged = new Map<string, Report["rules"][number]>();
	for (const { zone, rules } of found) {
		for (const { rule, source, count } of rules) {
			const key = `${source}\n${rule}`;
			const existing = merged.get(key) ?? { rule, source, count: 0, zones: [] };
			existing.count += count;
			existing.zones.push(zone);
			merged.set(key, existing);
		}
	}
	return [...merged.values()].sort((a, b) => b.count - a.count);
}

function merge<T extends Count>(items: T[]): T[] {
	const merged = new Map<string, T>();
	for (const item of items) {
		const existing = merged.get(item.key);
		if (existing) existing.count += item.count;
		else merged.set(item.key, { ...item });
	}
	return [...merged.values()].sort((a, b) => b.count - a.count);
}

/** Keeps the successes, with their original positions, and reports each failure. */
function settled<T>(results: PromiseSettledResult<T>[], onFailure: (reason: unknown, index: number) => void): { value: T; index: number }[] {
	return results.flatMap((result, index) => {
		if (result.status === "fulfilled") return [{ value: result.value, index }];
		onFailure(result.reason, index);
		return [];
	});
}

/** Collects failures, grouping zones that failed in the same way. */
class Problems {
	private readonly found = new Map<string, string[]>();
	private readonly missing = new Map<string, string[]>();

	add(what: string, reason?: unknown, zone?: string) {
		let why = reason === undefined ? "" : reason instanceof Error ? reason.message : String(reason);
		if (/too many subrequests/i.test(why)) why = "the Workers Free plan allows only 50 outgoing requests per report";
		const key = why ? `${what} could not be read: ${why}` : what;
		const list = reason instanceof MissingPermission ? this.missing : this.found;
		list.set(key, [...(list.get(key) ?? []), ...(zone ? [zone] : [])]);
	}

	list = () => this.describe(this.found);
	notPermitted = () => this.describe(this.missing);

	private describe(problems: Map<string, string[]>): string[] {
		return [...problems].map(([problem, zones]) => (zones.length > 0 ? `${problem} (${some(zones, 10)})` : problem));
	}
}
