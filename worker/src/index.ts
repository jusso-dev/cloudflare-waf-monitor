import { addressMatcher } from "./addresses.ts";
import { saveReport, trackFirewall } from "./history.ts";
import { escape, type Message, renderFailure, renderReport } from "./render.ts";
import { addFirewallChanges, buildReport } from "./report.ts";

export default {
	// Runs on the schedule in cloudflare.config.ts.
	async scheduled(controller, env) {
		await sendReport(env, new Date(controller.scheduledTime), { save: true });
	},

	// GET / shows a fresh report. POST /send emails one now.
	async fetch(request, env) {
		// Cloudflare sets this header itself, so visitors cannot fake it.
		const address = request.headers.get("CF-Connecting-IP") ?? "";
		try {
			if (!addressMatcher(env.ALLOWED_IPS)(address)) {
				return page(`Not allowed. Your IP address is ${escape(address || "unknown")}.`, 403);
			}
		} catch (error) {
			logError("access check failed", error);
			return page("ALLOWED_IPS is not valid. The Worker's logs say which entry is wrong.", 500);
		}

		const { pathname, origin } = new URL(request.url);
		try {
			if (pathname === "/" && request.method === "GET") {
				const { html } = await createReport(env, new Date());
				return page(html.replace("</body>", `${SEND_BUTTON}</body>`));
			}
			if (pathname === "/send" && request.method === "POST") {
				// Any website open in a browser on an allowed network can send requests
				// here, so only accept this from the report page or a command line.
				const from = request.headers.get("Origin");
				if (from && from !== origin) return page("Not allowed", 403);
				await sendReport(env, new Date());
				return page("Report sent. Check your inbox.");
			}
		} catch (error) {
			logError("request failed", error);
			return page(renderFailure(error, env.REPORT_NAME).html, 502);
		}
		return page("Not found", 404);
	},
} satisfies ExportedHandler<Env>;

const SEND_BUTTON =
	'<form method="post" action="/send" style="max-width:640px;margin:24px auto 0"><button style="font:inherit;font-size:14px;padding:8px 14px">Email this report now</button></form>';

async function createReport(env: Env, now: Date, { save = false } = {}): Promise<Message> {
	const report = await buildReport(
		{
			token: env.CF_API_TOKEN,
			hours: wholeNumber("REPORT_HOURS", env.REPORT_HOURS, 1, 360),
			maxEvents: wholeNumber("MAX_EVENTS", env.MAX_EVENTS, 100, 1_000_000),
			isOwn: addressMatcher(env.ALLOWED_IPS),
			intel: {
				abuseIpDbKey: env.ABUSEIPDB_API_KEY,
				shodanKey: env.SHODAN_API_KEY,
				custom: { name: env.INTEL_NAME, url: env.INTEL_URL, key: env.INTEL_KEY },
			},
		},
		now,
	);
	// A database problem should not cost anyone their report.
	const attempt = async (what: string, work: () => Promise<void>) => {
		try {
			await work();
		} catch (error) {
			report.problems.push(`${what}: ${error instanceof Error ? error.message : String(error)}`);
		}
	};
	await attempt("Firewall changes could not be tracked", async () => addFirewallChanges(report, await trackFirewall(env.HISTORY, report, { save })));
	if (save) await attempt("These results could not be saved for later", () => saveReport(env.HISTORY, report));
	for (const problem of report.problems) logError("check failed", problem);
	return renderReport(report, env.TIME_ZONE, env.REPORT_NAME);
}

function wholeNumber(name: string, value: string, min: number, max: number): number {
	const result = Number(value);
	if (Number.isInteger(result) && result >= min && result <= max) return result;
	throw new Error(`${name} must be a whole number from ${min} to ${max}. Change it in cloudflare.config.ts.`);
}

/** Only scheduled reports are saved. Extra ones overlap them, and would be counted twice. */
async function sendReport(env: Env, now: Date, options?: { save: boolean }): Promise<void> {
	let message: Message;
	let failure: unknown;
	try {
		message = await createReport(env, now, options);
	} catch (error) {
		failure = error;
		message = renderFailure(error, env.REPORT_NAME);
	}
	await env.EMAIL.send({
		to: env.EMAIL_TO.split(",").map((address) => address.trim()).filter(Boolean),
		from: { email: env.EMAIL_FROM, name: "Cloudflare security report" },
		...message,
	});
	// Still fail, so the run also shows as an error in the Cloudflare dashboard.
	if (failure) throw failure;
}

function page(body: string, status = 200): Response {
	return new Response(body, {
		status,
		headers: {
			"Content-Type": "text/html; charset=utf-8",
			"Cache-Control": "no-store",
			"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
			// Not "no-referrer": that would blank the Origin header /send relies on.
			"Referrer-Policy": "same-origin",
			"X-Content-Type-Options": "nosniff",
		},
	});
}

function logError(message: string, error: unknown) {
	console.error(JSON.stringify({ message, error: error instanceof Error ? error.message : String(error) }));
}
