// Reads the firewall's current rules, so that blocks are recognised and changes recorded.

import { getZoneRules, type IpRule, listIpRules, MissingPermission, type Zone, type ZoneRule } from "./cloudflare.ts";

export const ALL_ZONES = "all zones";

export interface FirewallRule {
	id: string;
	/** A zone's name, or ALL_ZONES for a rule that covers the whole account. */
	zone: string;
	kind: string;
	/** The address for an IP rule, or the description for the others. */
	name: string;
	action: string;
	enabled: boolean;
	settings: Record<string, unknown>;
	created?: string;
	updated: string;
}

export interface Block {
	/** An address or a range. */
	value: string;
	since: Date;
}

export interface Firewall {
	rules: FirewallRule[];
	/** Every zone and kind that was read, including those with no rules. */
	scopes: string[];
	/** Addresses and ranges that cannot reach any zone. */
	blocks: Block[];
}

const IP_RULE = "IP rule";
const PHASES = {
	http_request_firewall_custom: "Custom rule",
	http_ratelimit: "Rate limiting rule",
	http_request_firewall_managed: "Managed ruleset",
};

export const scopeOf = ({ zone, kind }: { zone: string; kind: string }) => `${zone}\n${kind}`;

/** Reads what the token allows. Anything it could not read is passed to onProblem. */
export async function readFirewall(
	token: string,
	accountId: string,
	zones: Zone[],
	onProblem: (what: string, reason: unknown, zone?: string) => void,
): Promise<Firewall> {
	const firewall: Firewall = { rules: [], scopes: [], blocks: [] };
	const add = (zone: string, kind: string, rules: FirewallRule[]) => {
		firewall.scopes.push(scopeOf({ zone, kind }));
		firewall.rules.push(...rules);
	};

	const [account, perZone, zoneRules] = await Promise.all([
		attempt(listIpRules(token, `accounts/${accountId}`, "Account Firewall Access Rules: Read")),
		Promise.all(zones.map((zone) => attempt(listIpRules(token, `zones/${zone.id}`, "Firewall Services: Read")))),
		Promise.all(zones.map((zone) => attempt(getZoneRules(token, zone.id, Object.keys(PHASES))))),
	]);

	if (account.value) add(ALL_ZONES, IP_RULE, account.value.map((rule) => ipRule(rule, ALL_ZONES)));
	const zonesReadable = perZone.some(({ value }) => value);
	// Some logins can manage zones but not the account. That is enough, so only mention
	// the account when nothing could be read, or when the problem is something else.
	if (account.error && !(account.error instanceof MissingPermission && zonesReadable)) {
		onProblem("Your list of blocked addresses", account.error);
	}
	zones.forEach((zone, index) => {
		const { value, error } = perZone[index]!;
		// A zone also lists the account's rules. Those are already covered above.
		const own = value?.filter((rule) => !account.value || rule.scope?.type === "zone");
		if (own) add(zone.name, IP_RULE, own.map((rule) => ipRule(rule, zone.name)));
		else if (account.value || zonesReadable) onProblem("Addresses blocked on single zones", error, zone.name);

		const rules = zoneRules[index]!;
		if (!rules.value) return onProblem("Firewall rules", rules.error, zone.name);
		for (const [phase, kind] of Object.entries(PHASES)) {
			const found = rules.value.get(phase) ?? [];
			add(zone.name, kind, found.map((rule) => zoneRule(rule, zone.name, kind)));
		}
	});

	firewall.blocks = blockedEverywhere(firewall.rules, zones);
	return firewall;
}

function ipRule(rule: IpRule, zone: string): FirewallRule {
	return {
		id: rule.id,
		zone,
		kind: IP_RULE,
		name: rule.configuration.value,
		action: rule.mode,
		enabled: !rule.paused,
		settings: { target: rule.configuration.target, notes: rule.notes },
		created: rule.created_on,
		updated: rule.modified_on ?? rule.created_on,
	};
}

function zoneRule(rule: ZoneRule, zone: string, kind: string): FirewallRule {
	const { expression, ratelimit, action_parameters } = rule;
	return {
		id: rule.ref ?? rule.id,
		zone,
		kind,
		name: rule.description || rule.ref || rule.id,
		action: rule.action,
		enabled: rule.enabled ?? true,
		settings: { expression, ratelimit, action_parameters },
		updated: rule.last_updated,
	};
}

/** Addresses blocked by one rule for the account, or by a rule on every one of its zones. */
function blockedEverywhere(rules: FirewallRule[], zones: Zone[]): Block[] {
	const found = new Map<string, { zones: Set<string>; since: number }>();
	for (const { kind, action, enabled, settings, name, zone, created } of rules) {
		// IP rules can also cover countries and networks, which are not addresses.
		if (kind !== IP_RULE || action !== "block" || !enabled || !String(settings.target).startsWith("ip")) continue;
		const block = found.get(name) ?? { zones: new Set(), since: 0 };
		block.zones.add(zone);
		block.since = Math.max(block.since, new Date(created!).getTime());
		found.set(name, block);
	}
	return [...found]
		.filter(([, block]) => block.zones.has(ALL_ZONES) || zones.every((zone) => block.zones.has(zone.name)))
		.map(([value, { since }]) => ({ value, since: new Date(since) }));
}

async function attempt<T>(promise: Promise<T>): Promise<{ value?: T; error?: unknown }> {
	try {
		return { value: await promise };
	} catch (error) {
		return { error };
	}
}
