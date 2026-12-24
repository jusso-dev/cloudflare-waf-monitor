// Keeps each scheduled report's results and every firewall change, so they can be
// compared and added up later.

import { type FirewallRule, scopeOf } from "./firewall.ts";
import type { Report } from "./report.ts";

const CREATE = `CREATE TABLE IF NOT EXISTS reports (
	period_end TEXT PRIMARY KEY,
	period_start TEXT NOT NULL,
	requests INTEGER NOT NULL,
	permitted INTEGER NOT NULL,
	blocked INTEGER NOT NULL,
	challenged INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	data TEXT NOT NULL
)`;

const SAVE = `INSERT OR REPLACE INTO reports
	(period_end, period_start, requests, permitted, blocked, challenged, bytes, data)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?)`;

/** Saves a report. Saving the same period again replaces it, so a repeated run is not counted twice. */
export async function saveReport(db: D1Database, report: Report): Promise<void> {
	const { requests, blocked, challenged, bytes } = report.current;
	await db.batch([
		db.prepare(CREATE),
		db
			.prepare(SAVE)
			.bind(
				report.period.end.toISOString(),
				report.period.start.toISOString(),
				requests,
				requests - blocked - challenged,
				blocked,
				challenged,
				bytes,
				JSON.stringify(details(report)),
			),
	]);
}

/** Everything else in the report. The README documents this shape, so add to it but do not rename. */
function details(report: Report) {
	return {
		zones: report.zones.map(({ name, current, serverErrors }) => ({ name, ...current, serverErrors })),
		statusClasses: Object.fromEntries(report.statusClasses),
		attackers: report.attackers.map(({ intel, ...attacker }) => ({ ...attacker, ...intel })),
		findings: report.findings.map(({ title, severity, subjects, added }) => ({ title, severity, count: subjects.length, subjects, added })),
		failingSites: report.failingSites,
		rules: report.rules,
		// Ordinary visitors' addresses are left out on purpose. They are personal
		// information, and nothing later needs them.
		permitted: { hosts: report.permitted.hosts, countries: report.permitted.countries },
		stopped: report.stopped,
		attention: report.attention.map(({ text }) => text),
		notChecked: [...report.problems, ...report.notPermitted],
	};
}

const CREATE_CHANGES = `CREATE TABLE IF NOT EXISTS firewall_changes (
	at TEXT NOT NULL,
	zone TEXT NOT NULL,
	kind TEXT NOT NULL,
	change TEXT NOT NULL,
	name TEXT NOT NULL,
	before TEXT,
	after TEXT
)`;

// One row holding the firewall as it was at the last scheduled report.
const CREATE_STATE = "CREATE TABLE IF NOT EXISTS firewall_state (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL)";

// All rows go in one statement, because the Workers Free plan allows only 50 in each run.
const SAVE_CHANGES = `INSERT INTO firewall_changes (at, zone, kind, change, name, before, after)
	SELECT value ->> 'at', value ->> 'zone', value ->> 'kind', value ->> 'change', value ->> 'name', value -> 'before', value -> 'after'
	FROM json_each(?)`;

interface State {
	scopes: string[];
	rules: FirewallRule[];
}

/** Compares the firewall with the last scheduled report, and saves what was added, changed or removed. */
export async function saveFirewallChanges(db: D1Database, { firewall, period }: Report): Promise<void> {
	await db.batch([db.prepare(CREATE_CHANGES), db.prepare(CREATE_STATE)]);
	const saved = await db.prepare("SELECT data FROM firewall_state").first<string>("data");
	const before: State = saved ? JSON.parse(saved) : { scopes: [], rules: [] };

	const read = new Set(firewall.scopes);
	const seenBefore = new Set(before.scopes);
	const old = new Map(before.rules.map((rule) => [keyOf(rule), rule]));
	const current = new Set(firewall.rules.map(keyOf));
	const changes = [];

	for (const rule of firewall.rules) {
		const previous = old.get(keyOf(rule));
		if (!previous) {
			// Cloudflare says when an IP rule was created, but not the others. The first
			// time those are read, all that is known is that they already existed.
			const change = rule.created || seenBefore.has(scopeOf(rule)) ? "added" : "existing";
			changes.push(describeChange(change, rule, rule.created ?? rule.updated, undefined, rule));
		} else if (content(previous) !== content(rule)) {
			changes.push(describeChange("changed", rule, rule.updated, previous, rule));
		}
	}
	// Something that could not be read today has not been removed, so it is kept as it was.
	const unread = before.rules.filter((rule) => !read.has(scopeOf(rule)));
	for (const rule of before.rules) {
		if (read.has(scopeOf(rule)) && !current.has(keyOf(rule))) {
			changes.push(describeChange("removed", rule, period.end.toISOString(), rule, undefined));
		}
	}

	const state: State = { scopes: [...new Set([...before.scopes, ...firewall.scopes])], rules: [...unread, ...firewall.rules] };
	// Saved together, so that a change is never lost or recorded twice.
	await db.batch([
		db.prepare(SAVE_CHANGES).bind(JSON.stringify(changes)),
		db.prepare("INSERT OR REPLACE INTO firewall_state (id, data) VALUES (1, ?)").bind(JSON.stringify(state)),
	]);
}

const keyOf = (rule: FirewallRule) => `${scopeOf(rule)}\n${rule.id}`;
const content = ({ name, action, enabled, settings }: FirewallRule) => JSON.stringify({ name, action, enabled, ...settings });

function describeChange(change: string, { zone, kind, name }: FirewallRule, at: string, before?: FirewallRule, after?: FirewallRule) {
	const json = (rule?: FirewallRule) => rule && JSON.parse(content(rule));
	return { at: new Date(at).toISOString(), zone, kind, change, name, before: json(before), after: json(after) };
}
