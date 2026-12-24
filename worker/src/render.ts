// Turns a report into an email subject, plain text and HTML.

import type { Totals } from "./cloudflare.ts";
import type { Report, ReportZone } from "./report.ts";

export interface Message {
	subject: string;
	text: string;
	html: string;
}

const SOURCES: Record<string, string> = {
	asn: "IP access rules",
	bic: "Browser Integrity Check",
	botfight: "Bot Fight Mode",
	botmanagement: "Bot Management",
	country: "IP access rules",
	firewallcustom: "Custom rules",
	firewallmanaged: "Managed rules",
	firewallrules: "Firewall rules",
	hot: "Hotlink Protection",
	ip: "IP access rules",
	iprange: "IP access rules",
	l7ddos: "DDoS protection",
	ratelimit: "Rate limiting",
	securitylevel: "Security Level",
	uablock: "User Agent Blocking",
	waf: "Managed rules",
	zonelockdown: "Zone Lockdown",
};

const number = new Intl.NumberFormat("en-AU");
const regions = new Intl.DisplayNames(["en"], { type: "region" });
const format = (value: number) => number.format(Math.round(value));
const plural = (count: number, word: string) => `${format(count)} ${word}${count === 1 ? "" : "s"}`;
const sourceName = (source: string) => SOURCES[source.toLowerCase()] ?? source;

function countryName(code: string): string {
	if (code === "T1") return "Tor network";
	if (code === "" || code === "XX") return "Unknown";
	try {
		return regions.of(code) ?? code;
	} catch {
		return code;
	}
}

// Below this, a percentage makes a couple of events look like a surge.
const MIN_FOR_PERCENTAGE = 20;

/** For example "up 40%", or "" when a percentage would be wrong or misleading. */
function change(current: Totals, previous: Totals): string {
	if (current.partial || previous.partial || previous.blocked < MIN_FOR_PERCENTAGE) return "";
	const percent = Math.round(((current.blocked - previous.blocked) / previous.blocked) * 100);
	if (percent === 0) return "unchanged";
	return `${percent > 0 ? "up" : "down"} ${format(Math.abs(percent))}%`;
}

function zoneChange({ current, previous }: ReportZone): string {
	return change(current, previous) || `was ${format(previous.blocked)}${previous.partial ? "+" : ""}`;
}

/** Explains the one failure that has a clear cause but an unhelpful message. */
function explain(reason: string): string {
	return /too many subrequests/i.test(reason) ? "the Workers Free plan can only read about 48 zones" : reason;
}

function periodLength(hours: number): string {
	return hours % 24 === 0 && hours > 24 ? `${hours / 24} days` : plural(hours, "hour");
}

interface Table {
	title: string;
	/** The first column is a name. The rest are figures, aligned right. */
	columns: string[];
	rows: { name: string; detail?: string; figures: string[] }[];
}

/** The report's content, shared by the text and HTML versions. */
function describe(report: Report, timeZone: string) {
	const date = new Intl.DateTimeFormat("en-AU", { timeZone, dateStyle: "medium", timeStyle: "short" });
	const { current, previous } = report;
	const length = periodLength(report.hours);
	const trend = change(current, previous);
	const blocked = `${current.partial ? "at least " : ""}${format(current.blocked)} blocked`;

	const summary = [
		`${blocked[0]!.toUpperCase()}${blocked.slice(1)} and ${format(current.challenged)} challenged in the last ${length}, across ${plural(report.zones.length, "zone")}.`,
	];
	if (trend) summary.push(`Blocks are ${trend} on the ${length} before (${format(previous.blocked)}).`);
	else if (!previous.partial) summary.push(`Blocked in the ${length} before: ${format(previous.blocked)}.`);

	// A zone that dropped to nothing is worth showing too.
	const isActive = (zone: ReportZone) =>
		zone.current.blocked + zone.current.challenged + zone.previous.blocked + zone.previous.challenged > 0;
	const quiet = report.zones.filter((zone) => !isActive(zone)).map((zone) => zone.name);
	const ranked = (counts: [string, number][], name: (key: string) => string) =>
		counts.map(([key, count]) => ({ name: name(key), figures: [format(count)] }));

	const tables: Table[] = [
		{
			title: "Zones",
			columns: ["Zone", "Blocked", "Change", "Challenged"],
			rows: report.zones.filter(isActive).map((zone) => {
				const more = zone.current.partial ? "+" : "";
				return {
					name: zone.name,
					figures: [format(zone.current.blocked) + more, zoneChange(zone), format(zone.current.challenged) + more],
				};
			}),
		},
		{
			title: "Top rules",
			columns: ["Rule", "Events"],
			rows: report.rules.map((rule) => ({
				name: rule.rule,
				detail: `${sourceName(rule.source)}, ${rule.zone}`,
				figures: [format(rule.count)],
			})),
		},
		{ title: "Top source addresses", columns: ["Address", "Events"], rows: ranked(report.addresses, (address) => address) },
		{ title: "Top countries", columns: ["Country", "Events"], rows: ranked(report.countries, countryName) },
		{ title: "Most targeted hosts", columns: ["Host", "Events"], rows: ranked(report.hosts, (host) => host || "Unknown") },
	].filter((table) => table.rows.length > 0);

	const notes: string[] = [];
	if (quiet.length > 0) notes.push(`Nothing blocked or challenged in either period: ${quiet.join(", ")}.`);
	if (current.partial || previous.partial) {
		notes.push("Figures marked + are too low, because that zone had more events than the report reads. Only the newest were counted.");
	}
	notes.push("Tables count blocked and challenged events. One request can cause more than one event, and Cloudflare estimates counts for busy zones.");

	return {
		period: `${date.format(report.period.start)} to ${date.format(report.period.end)} (${timeZone})`,
		summary,
		problems: report.failures.map(({ zones, reason }) => `${zones.join(", ")} could not be read: ${explain(reason)}`),
		tables,
		notes,
		headline: blocked + (trend ? ` (${trend})` : ""),
	};
}

export function renderReport(report: Report, timeZone: string): Message {
	const content = describe(report, timeZone);
	const failed = report.failures.reduce((total, failure) => total + failure.zones.length, 0);
	return {
		subject:
			`Cloudflare security report: ${content.headline}` + (failed ? `, ${plural(failed, "zone")} not read` : ""),
		text: renderText(content),
		html: page(renderHtml(content)),
	};
}

/** Sent instead of the report when it could not be produced, so silence never looks like good news. */
export function renderFailure(error: unknown): Message {
	const reason = error instanceof Error ? error.message : String(error);
	return {
		subject: "Cloudflare security report failed",
		text: `Your Cloudflare security report could not be produced.\n\n${reason}\n`,
		html: page(`<h1 style="${H1}">Your Cloudflare security report could not be produced</h1><p style="${P}">${escape(reason)}</p>`),
	};
}

type Content = ReturnType<typeof describe>;

function renderText(content: Content): string {
	const lines = ["CLOUDFLARE SECURITY REPORT", content.period, "", ...content.summary];
	if (content.problems.length > 0) lines.push("", ...content.problems.map((problem) => `PROBLEM: ${problem}`));
	for (const table of content.tables) {
		lines.push("", table.title.toUpperCase());
		for (const { name, detail, figures } of table.rows) {
			const label = detail ? `${name} (${detail})` : name;
			const values = figures.length === 1 ? figures[0] : figures.map((figure, index) => `${table.columns[index + 1]} ${figure}`).join(", ");
			lines.push(`- ${label}: ${values}`);
		}
	}
	lines.push("", ...content.notes);
	return `${lines.join("\n")}\n`;
}

// Email clients ignore most stylesheets, so styles are set on each element.
const FONT = "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const H1 = "margin:0 0 4px;font-size:22px;line-height:1.3;color:#191919";
const H2 = "margin:28px 0 8px;font-size:16px;line-height:1.3;color:#191919";
const P = "margin:0 0 8px;font-size:15px;line-height:1.5;color:#191919";
const SMALL = "margin:0 0 8px;font-size:13px;line-height:1.5;color:#595959";
// Outlook does not pass the page font into tables, so cells repeat it.
const CELL = `${FONT};padding:8px 0;border-bottom:1px solid #e3e3e3;font-size:14px;line-height:1.4;vertical-align:top;color:#191919`;
const NAME_CELL = `${CELL};text-align:left;overflow-wrap:anywhere`;
const FIGURE_CELL = `${CELL};padding-left:16px;text-align:right;white-space:nowrap`;
const HEADING = ";font-size:13px;font-weight:600;color:#595959";

// Rule names, hostnames and addresses all come from outside, so every value is escaped.
export function escape(value: string): string {
	return value.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);
}

function renderHtml(content: Content): string {
	const paragraphs = (style: string, values: string[]) => values.map((value) => `<p style="${style}">${escape(value)}</p>`).join("");
	const problems = content.problems.length
		? `<div style="margin:16px 0;padding:12px 16px 4px;border-left:4px solid #dc3c3d;background:#fdf1f1">${paragraphs(P, content.problems)}</div>`
		: "";
	return [
		`<h1 style="${H1}">Cloudflare security report</h1>`,
		paragraphs(`${SMALL};margin-bottom:20px`, [content.period]),
		paragraphs(`${P};font-size:17px`, content.summary),
		problems,
		...content.tables.map(renderTable),
		`<div style="margin-top:28px">${paragraphs(SMALL, content.notes)}</div>`,
	].join("");
}

function renderTable(table: Table): string {
	const [name, ...figures] = table.columns;
	const heading =
		`<th style="${NAME_CELL}${HEADING}">${name}</th>` +
		figures.map((figure) => `<th style="${FIGURE_CELL}${HEADING}">${figure}</th>`).join("");
	const rows = table.rows.map(({ name, detail, figures }) => {
		const second = detail ? `<br><span style="font-size:13px;color:#595959">${escape(detail)}</span>` : "";
		const cells = figures.map((figure) => `<td style="${FIGURE_CELL}">${escape(figure)}</td>`).join("");
		return `<tr><td style="${NAME_CELL}">${escape(name)}${second}</td>${cells}</tr>`;
	});
	return `<h2 style="${H2}">${table.title}</h2><table style="width:100%;border-collapse:collapse"><tr>${heading}</tr>${rows.join("")}</table>`;
}

function page(body: string): string {
	return (
		`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="color-scheme" content="light"><title>Cloudflare security report</title></head>` +
		`<body style="margin:0;padding:24px 16px;background:#ffffff;${FONT}">` +
		// Outlook on Windows ignores max-width, so it gets a fixed-width table.
		`<!--[if mso]><table role="presentation" width="640" align="center"><tr><td style="${FONT}"><![endif]-->` +
		`<div style="max-width:640px;margin:0 auto">${body}</div>` +
		`<!--[if mso]></td></tr></table><![endif]--></body></html>`
	);
}
