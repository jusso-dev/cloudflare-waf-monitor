// Plain descriptions of Cloudflare Security Center findings.

import type { Insight } from "./cloudflare.ts";

interface Description {
	title: string;
	advice: string;
	/** Worth raising whatever severity Cloudflare gives it. */
	urgent?: boolean;
}

const DESCRIPTIONS: Record<string, Description> = {
	access_policy_insecure: {
		title: "Access policy lets anyone in",
		advice: "If that is not intended, tighten the policy in Zero Trust.",
	},
	cname_record_dangling: {
		title: "DNS record points to something that no longer exists",
		advice: "Someone else could claim it and take over the address. Delete the record or fix its target.",
		urgent: true,
	},
	a_record_dangling: {
		title: "DNS record points to a server that no longer exists",
		advice: "Someone else could take over the address. Delete the record or fix its target.",
		urgent: true,
	},
	cname_record_not_proxied: {
		title: "Not protected by Cloudflare",
		advice: "The DNS record bypasses the proxy, so no firewall rules apply. Turn the proxy on if this is a website.",
	},
	a_record_not_proxied: {
		title: "Server address exposed",
		advice: "The DNS record bypasses the proxy, so no firewall rules apply. Turn the proxy on if this is a website.",
	},
	hsts_not_enabled: { title: "HSTS is off", advice: "Browsers can be tricked into using plain HTTP. Turn on HSTS." },
	tls_version_old: { title: "Outdated TLS versions allowed", advice: "Set the minimum TLS version to 1.2." },
	always_https_not_enabled: { title: "Plain HTTP is not redirected", advice: "Turn on Always Use HTTPS." },
	dmarc_record_insecure_policy: { title: "DMARC policy is too weak", advice: "Set the policy to quarantine or reject." },
	dmarc_record_missing: { title: "No DMARC record", advice: "Others can send email as this domain. Add a DMARC record." },
	spf_record_missing: { title: "No SPF record", advice: "Others can send email as this domain. Add an SPF record." },
	non_mail_domain_unprotected: {
		title: "Domain without email can be spoofed",
		advice: "Add SPF and DMARC records that reject all email.",
	},
};

const SEVERITIES = ["critical", "high", "moderate", "low"];

/** Lower is worse. */
export const severityRank = (severity: string) => {
	const rank = SEVERITIES.indexOf(severity.toLowerCase());
	return rank === -1 ? SEVERITIES.length : rank;
};
const isSerious = (severity: string) => severityRank(severity) <= 1;

/** Security Center mixes real problems with product suggestions, such as turning on Argo. */
export const isSecurityFinding = (insight: Insight) => insight.issue_type !== "configuration_suggestion" || isSerious(insight.severity);

export function describeInsight({ issue_class: name, severity }: Insight) {
	const known = DESCRIPTIONS[name];
	const words = name.replaceAll("_", " ");
	return {
		title: known?.title ?? words.charAt(0).toUpperCase() + words.slice(1),
		advice: known?.advice ?? "See Security Center in the Cloudflare dashboard.",
		urgent: known?.urgent ?? isSerious(severity),
	};
}
