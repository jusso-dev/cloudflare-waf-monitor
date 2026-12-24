// Keeps each scheduled report's results, so they can be compared and added up later.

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
