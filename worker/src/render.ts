// Turns a report into an email subject, plain text and HTML.

import type { Totals } from "./cloudflare.ts";
import { ALL_ZONES } from "./firewall.ts";
import type { FirewallChange } from "./history.ts";
import { type Attacker, type AttentionItem, type Report, some } from "./report.ts";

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

// What a server error status usually means for a site behind Cloudflare.
const SERVER_ERRORS: Record<number, string> = {
	520: "your server sent a reply Cloudflare could not understand",
	521: "your server refused the connection",
	522: "your server did not answer in time",
	523: "your server could not be reached",
	524: "your server took too long to respond",
	525: "the TLS handshake with your server failed",
	526: "your server's certificate is not valid",
	530: "Cloudflare could not find your server, often a stopped tunnel or a DNS problem",
};

// Below this, a percentage makes a couple of events look like a surge.
const MIN_FOR_PERCENTAGE = 20;

/** For example "up 40%", or "" when a percentage would mislead. */
function change(current: number, previous: number): string {
	if (previous < MIN_FOR_PERCENTAGE) return "";
	const percent = Math.round(((current - previous) / previous) * 100);
	if (percent === 0) return "unchanged";
	return `${percent > 0 ? "up" : "down"} ${format(Math.abs(percent))}%`;
}

function share(part: number, whole: number): string {
	if (whole === 0) return "0%";
	const percent = (part / whole) * 100;
	return `${percent > 0 && percent < 0.1 ? "<0.1" : percent.toLocaleString("en-AU", { maximumFractionDigits: 1 })}%`;
}

function size(bytes: number): string {
	const units = ["B", "KB", "MB", "GB", "TB"];
	const power = bytes < 1 ? 0 : Math.min(units.length - 1, Math.floor(Math.log10(bytes) / 3));
	return `${(bytes / 1000 ** power).toLocaleString("en-AU", { maximumFractionDigits: 1 })} ${units[power]}`;
}

const permitted = (totals: Totals) => totals.requests - totals.blocked - totals.challenged;

function periodLength(hours: number): string {
	return hours % 24 === 0 && hours > 24 ? `${hours / 24} days` : plural(hours, "hour");
}

interface Table {
	title: string;
	/** Shown under the title. */
	intro?: string;
	/** The first column is a name. The rest are figures, aligned right. */
	columns: string[];
	rows: { name: string; detail?: string; figures: string[] }[];
	/** Shown in place of the table when there are no rows. Without it, the title goes too. */
	empty?: string;
}

/** The report's content, shared by the text and HTML versions. */
function describe(report: Report, timeZone: string, name: string) {
	const date = new Intl.DateTimeFormat("en-AU", { timeZone, dateStyle: "medium", timeStyle: "short" });
	const { current, previous } = report;
	const length = periodLength(report.hours);
	const blocks = change(current.blocked, previous.blocked);
	const traffic = change(current.requests, previous.requests);

	const summary = [
		`${format(current.requests)} requests in the last ${length}, across ${plural(report.zones.length, "zone")}. ` +
			`${format(permitted(current))} were permitted (${share(permitted(current), current.requests)}), ` +
			`${format(current.blocked)} blocked and ${format(current.challenged)} challenged. ${size(current.bytes)} was served.`,
	];
	if (traffic || blocks) {
		const parts = [traffic && `traffic is ${traffic}`, blocks && `blocks are ${blocks}`].filter(Boolean).join(" and ");
		summary.push(`${parts.charAt(0).toUpperCase()}${parts.slice(1)} on the ${length} before.`);
	}

	const counts = (items: { key: string; count: number }[], name: (key: string) => string = (key) => key || "Unknown") =>
		items.map(({ key, count }) => ({ name: name(key), figures: [format(count)] }));
	const statusRow = (statusClass: number, name: string) => {
		const count = report.statusClasses.get(statusClass) ?? 0;
		return { name, figures: [format(count), share(count, permitted(current))] };
	};
	const services = report.intelServices.join(", ");
	const added = report.attention.filter(({ isNew }) => isNew).length;

	const sections: Table[] = [
		{
			title: "Zones",
			columns: ["Zone", "Requests", "Permitted", "Blocked"],
			rows: report.zones.map((zone) => {
				const blockChange = change(zone.current.blocked, zone.previous.blocked);
				const details = [
					zone.current.challenged > 0 && `${format(zone.current.challenged)} challenged`,
					zone.serverErrors > 0 && plural(zone.serverErrors, "server error"),
					blockChange && `blocks ${blockChange}`,
				];
				return {
					name: zone.name,
					detail: details.filter(Boolean).join(", "),
					figures: [format(zone.current.requests), format(permitted(zone.current)), format(zone.current.blocked)],
				};
			}),
		},
		{
			title: "Most-blocked addresses",
			intro:
				"How many of their requests were blocked, how many were let in, and how many of those got a successful reply. Addresses you have since blocked are listed last." +
				(services ? ` Checked against ${services}.` : " No threat intelligence service is set up."),
			columns: ["Address", "Blocked", "Let in", "Succeeded"],
			rows: report.attackers.map((attacker) => ({
				name: attacker.country ? `${attacker.address} (${attacker.country})` : attacker.address,
				detail: verdict(attacker, timeZone),
				figures: [format(attacker.blocked), format(attacker.permitted), format(attacker.succeeded)],
			})),
		},
		{
			title: "Failing sites",
			intro: "Sites where at least 5% of permitted requests ended in a server error.",
			columns: ["Site", "Errors", "Share"],
			rows: report.failingSites.slice(0, 10).map(({ host, status, count, share: part }) => ({
				name: host,
				detail: `Mostly ${status}: ${SERVER_ERRORS[status] ?? "your server or Worker reported an error"}`,
				figures: [format(count), share(part, 1)],
			})),
		},
		...firewallTable(report, timeZone),
		{
			title: "Settings to fix",
			intro: `From Cloudflare Security Center, plus each zone's encryption mode.${report.suggestions > 0 ? ` Another ${plural(report.suggestions, "item")} there are only suggestions.` : ""} Dismiss a Security Center finding there to hide it here.`,
			columns: ["Finding", "Severity", "Found"],
			rows: report.findings.map(({ title, advice, severity, subjects, added }) => ({
				name: title,
				detail: `${advice} Affects ${some(subjects)}.${added > 0 ? ` ${format(added)} new.` : ""}`,
				figures: [severity, format(subjects.length)],
			})),
		},
		{
			title: "How permitted requests were answered",
			columns: ["Response", "Requests", "Share"],
			rows: [
				statusRow(2, "Answered normally (2xx)"),
				statusRow(3, "Redirected or unchanged (3xx)"),
				statusRow(4, "Not found or refused by the site (4xx)"),
				statusRow(5, "Server error (5xx)"),
			],
		},
		{ title: "Busiest sites", columns: ["Site", "Permitted"], rows: counts(report.permitted.hosts) },
		{
			title: "Busiest visitors",
			columns: ["Address", "Permitted"],
			rows: report.permitted.addresses.map(({ key, country, count, own }) => ({
				name: `${key}${country ? ` (${country})` : ""}`,
				detail: own ? "Your network" : undefined,
				figures: [format(count)],
			})),
		},
		{ title: "Visitor countries", columns: ["Country", "Permitted"], rows: counts(report.permitted.countries, countryName) },
		{
			title: "Rules that stopped the most",
			intro: report.rulesPartial ? "Some busy zones had more events than the report reads, so their newest events are counted here." : undefined,
			columns: ["Rule", "Events"],
			rows: report.rules.map((rule) => ({
				name: rule.rule,
				detail: `${sourceName(rule.source)}, on ${some(rule.zones)}`,
				figures: [format(rule.count)],
			})),
		},
		{ title: "Most attacked sites", columns: ["Site", "Stopped"], rows: counts(report.stopped.hosts) },
		{ title: "Where attacks came from", columns: ["Country", "Stopped"], rows: counts(report.stopped.countries, countryName) },
	];
	const tables = sections.filter((table) => table.rows.length > 0 || table.empty);

	return {
		title: title(name),
		period: `${date.format(report.period.start)} to ${date.format(report.period.end)} (${timeZone})`,
		summary,
		attention: report.attention.map((item) => attentionText(item, timeZone)),
		problems: [...report.problems, ...report.notPermitted],
		tables,
		notes: ["Stopped means blocked or challenged. Cloudflare estimates counts for busy zones, so figures can differ slightly from its dashboard."],
		headline:
			(report.attention.length > 0 ? `${format(report.attention.length)} to check${added > 0 ? ` (${format(added)} new)` : ""}, ` : "") +
			`${format(current.blocked)} blocked${blocks ? ` (${blocks})` : ""}`,
	};
}

const MAX_CHANGES = 15;

function firewallTable({ firewall, firewallChanges, zones }: Report, timeZone: string): Table[] {
	// With nothing to compare, "no changes" would be a guess.
	if (!firewallChanges || firewall.scopes.length === 0) return [];
	// The same change on several zones is shown once.
	const groups = new Map<string, FirewallChange & { zones: Set<string> }>();
	for (const change of firewallChanges) {
		const key = JSON.stringify([change.change, change.kind, change.before, change.after]);
		const group = groups.get(key) ?? { ...change, zones: new Set() };
		group.zones.add(change.zone);
		groups.set(key, group);
	}
	const when = new Intl.DateTimeFormat("en-AU", { timeZone, day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });
	const extra = groups.size - MAX_CHANGES;
	const intro = [
		extra > 0 && `Showing the newest ${MAX_CHANGES}. Another ${plural(extra, "change")} ${extra === 1 ? "is" : "are"} in the saved results.`,
		firewallChanges.some(({ change }) => change === "removed") && "Cloudflare does not say when a rule was deleted, so removals show when this report noticed.",
	];
	return [
		{
			title: "Firewall changes",
			intro: intro.filter(Boolean).join(" "),
			columns: ["Change", "When"],
			empty: "No blocks or firewall rules were added, changed or removed.",
			rows: [...groups.values()].slice(0, MAX_CHANGES).map((group) => ({
				name: `${group.change.charAt(0).toUpperCase()}${group.change.slice(1)}: ${group.name}`,
				detail: changeDetail(group, zones.length),
				figures: [when.format(new Date(group.at))],
			})),
		},
	];
}

function changeDetail({ kind, before, after, zones }: FirewallChange & { zones: Set<string> }, zoneCount: number): string {
	const rule = (after ?? before)!;
	const everywhere = zones.has(ALL_ZONES) || (zoneCount > 1 && zones.size >= zoneCount);
	const where = everywhere ? ALL_ZONES : some([...zones]);
	const edits: string[] = [];
	if (before && after) {
		if (before.enabled !== after.enabled) edits.push(after.enabled ? "Turned on" : "Turned off");
		if (before.action !== after.action) edits.push(`Action changed from ${before.action} to ${after.action}`);
		if (before.name !== after.name) edits.push(`Renamed from ${before.name}`);
		// Named, not shown: a rule's conditions can contain secret values.
		const others = [...new Set([...Object.keys(before), ...Object.keys(after)])]
			.filter((key) => !["enabled", "action", "name"].includes(key) && JSON.stringify(before[key]) !== JSON.stringify(after[key]))
			.map((key) => SETTING_NAMES[key] ?? key);
		if (others.length > 0) edits.push(`Edited: ${others.join(", ")}`);
	}
	return [`${kind} (${rule.action}), on ${where}`, ...edits, rule.notes].filter(Boolean).join(". ");
}

const SETTING_NAMES: Record<string, string> = {
	expression: "conditions",
	ratelimit: "rate limit",
	action_parameters: "action settings",
};

function attentionText({ text, isNew, openSince }: AttentionItem, timeZone: string): string {
	if (isNew) return `New: ${text}`;
	if (!openSince) return text;
	return `${text} Open since ${day(openSince, timeZone)}.`;
}

const day = (date: Date, timeZone: string) => new Intl.DateTimeFormat("en-AU", { timeZone, dateStyle: "medium" }).format(date);

function verdict({ intel, blockedSince }: Attacker, timeZone: string): string {
	const status = blockedSince && `Blocked on all zones since ${day(blockedSince, timeZone)}`;
	return [status, intel?.network, intel?.findings.join("; ")].filter(Boolean).join(". ");
}

/** The name tells reports for different accounts apart. */
const title = (name: string) => `Cloudflare security report${name ? ` for ${name}` : ""}`;

export function renderReport(report: Report, timeZone: string, name: string): Message {
	const content = describe(report, timeZone, name);
	return {
		subject: `${content.title}: ${content.headline}${report.problems.length > 0 ? ", some checks failed" : ""}`,
		text: renderText(content),
		html: page(renderHtml(content)),
	};
}

/** Sent instead of the report when it could not be produced, so silence never looks like good news. */
export function renderFailure(error: unknown, name: string): Message {
	const reason = error instanceof Error ? error.message : String(error);
	return {
		subject: `${title(name)} failed`,
		text: `${title(name)} could not be produced.\n\n${reason}\n`,
		html: page(`<h1 style="${H1}">${escape(title(name))} could not be produced</h1><p style="${P}">${escape(reason)}</p>`),
	};
}

type Content = ReturnType<typeof describe>;
const ALL_CLEAR = "Nothing stood out.";

function renderText(content: Content): string {
	const lines = [content.title.toUpperCase(), content.period, "", ...content.summary, "", "NEEDS ATTENTION"];
	lines.push(...(content.attention.length > 0 ? content.attention.map((item) => `- ${item}`) : [ALL_CLEAR]));
	if (content.problems.length > 0) lines.push("", "NOT CHECKED", ...content.problems.map((problem) => `- ${problem}`));
	for (const table of content.tables) {
		lines.push("", table.title.toUpperCase());
		if (table.intro) lines.push(table.intro);
		if (table.rows.length === 0 && table.empty) lines.push(table.empty);
		for (const { name, detail, figures } of table.rows) {
			const values = figures.length === 1 ? figures[0] : figures.map((figure, index) => `${table.columns[index + 1]} ${figure}`).join(", ");
			lines.push(`- ${name}: ${values}`);
			if (detail) lines.push(`  ${detail}`);
		}
	}
	lines.push("", ...content.notes);
	return `${lines.join("\n")}\n`;
}

// Email clients ignore most stylesheets, so styles are set on each element. Cells keep
// theirs short, because Gmail cuts off messages over 102 KB.
const FONT = "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const H1 = "margin:0 0 4px;font-size:22px;line-height:1.3;color:#191919";
const H2 = "margin:28px 0 8px;font-size:16px;line-height:1.3;color:#191919";
const P = "margin:0 0 8px;font-size:15px;line-height:1.5;color:#191919";
const SMALL = "margin:0 0 8px;font-size:13px;line-height:1.5;color:#595959";
// Outlook does not pass the page font into tables, so each table repeats it.
const TABLE = `width:100%;border-collapse:collapse;${FONT};font-size:14px;line-height:1.4;color:#191919`;
const NAME_CELL = "padding:8px 0;border-bottom:1px solid #e3e3e3;overflow-wrap:anywhere";
const FIGURE_CELL = "padding:8px 0 8px 14px;border-bottom:1px solid #e3e3e3;white-space:nowrap";
const MUTED = "font-size:13px;color:#595959";

// Rule names, hostnames and addresses all come from outside, so every value is escaped.
export function escape(value: string): string {
	return value.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);
}

function renderHtml(content: Content): string {
	const paragraphs = (style: string, values: string[]) => values.map((value) => `<p style="${style}">${escape(value)}</p>`).join("");
	const box = (title: string, items: string[], border: string, background: string) =>
		`<div style="margin:16px 0;padding:12px 16px 6px;border-left:4px solid ${border};background:${background}">` +
		`<p style="${P};font-weight:600">${title}</p>${paragraphs(P, items)}</div>`;
	return [
		`<h1 style="${H1}">${escape(content.title)}</h1>`,
		paragraphs(`${SMALL};margin-bottom:20px`, [content.period]),
		paragraphs(`${P};font-size:17px`, content.summary),
		content.attention.length > 0
			? box("Needs attention", content.attention, "#dc3c3d", "#fdf1f1")
			: box("Needs attention", [ALL_CLEAR], "#0aac23", "#eff9f0"),
		content.problems.length > 0 ? box("Not checked", content.problems, "#b87b00", "#fdf6e7") : "",
		...content.tables.map(renderTable),
		`<div style="margin-top:28px">${paragraphs(SMALL, content.notes)}</div>`,
	].join("");
}

function renderTable({ title, intro, columns, rows, empty }: Table): string {
	if (rows.length === 0) return `<h2 style="${H2}">${title}</h2><p style="${SMALL}">${escape(empty ?? "")}</p>`;
	const [name, ...figures] = columns;
	const heading =
		`<th align="left" style="${NAME_CELL};${MUTED}">${name}</th>` +
		figures.map((figure) => `<th align="right" style="${FIGURE_CELL};${MUTED}">${figure}</th>`).join("");
	const body = rows.map(({ name, detail, figures }) => {
		const second = detail ? `<br><span style="${MUTED}">${escape(detail)}</span>` : "";
		const cells = figures.map((figure) => `<td align="right" valign="top" style="${FIGURE_CELL}">${escape(figure)}</td>`).join("");
		return `<tr><td valign="top" style="${NAME_CELL}">${escape(name)}${second}</td>${cells}</tr>`;
	});
	return (
		`<h2 style="${H2}">${title}</h2>` +
		(intro ? `<p style="${SMALL}">${escape(intro)}</p>` : "") +
		`<table style="${TABLE}"><tr>${heading}</tr>${body.join("")}</table>`
	);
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
