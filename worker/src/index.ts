import { BlockList, isIP } from "node:net";
import { escape, type Message, renderFailure, renderReport } from "./render.ts";
import { buildReport } from "./report.ts";

export default {
	// Runs on the schedule in cloudflare.config.ts.
	async scheduled(controller, env) {
		await sendReport(env, new Date(controller.scheduledTime));
	},

	// GET / shows a fresh report. POST /send emails one now.
	async fetch(request, env) {
		// Cloudflare sets this header itself, so visitors cannot fake it.
		const address = request.headers.get("CF-Connecting-IP") ?? "";
		try {
			if (!isAllowed(address, env.ALLOWED_IPS)) {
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
			return page(renderFailure(error).html, 502);
		}
		return page("Not found", 404);
	},
} satisfies ExportedHandler<Env>;

const SEND_BUTTON =
	'<form method="post" action="/send" style="max-width:640px;margin:24px auto 0"><button style="font:inherit;font-size:14px;padding:8px 14px">Email this report now</button></form>';

async function createReport(env: Env, now: Date): Promise<Message> {
	const hours = wholeNumber("REPORT_HOURS", env.REPORT_HOURS, 1, 360);
	const maxEvents = wholeNumber("MAX_EVENTS", env.MAX_EVENTS, 100, 1_000_000);
	const report = await buildReport(env.CF_API_TOKEN, hours, maxEvents, now);
	for (const failure of report.failures) logError(`could not read ${failure.zones.join(", ")}`, failure.reason);
	return renderReport(report, env.TIME_ZONE);
}

function wholeNumber(name: string, value: string, min: number, max: number): number {
	const result = Number(value);
	if (Number.isInteger(result) && result >= min && result <= max) return result;
	throw new Error(`${name} must be a whole number from ${min} to ${max}. Change it in cloudflare.config.ts.`);
}

async function sendReport(env: Env, now: Date): Promise<void> {
	let message: Message;
	let failure: unknown;
	try {
		message = await createReport(env, now);
	} catch (error) {
		failure = error;
		message = renderFailure(error);
	}
	await env.EMAIL.send({
		to: env.EMAIL_TO.split(",").map((address) => address.trim()),
		from: { email: env.EMAIL_FROM, name: "Cloudflare security report" },
		...message,
	});
	// Still fail, so the run also shows as an error in the Cloudflare dashboard.
	if (failure) throw failure;
}

/**
 * Checks an address against ALLOWED_IPS, a comma-separated list of addresses and
 * ranges. An empty list allows nobody.
 */
function isAllowed(address: string, allowedIps: string): boolean {
	const allowed = new BlockList();
	for (const entry of allowedIps.split(",").map((part) => part.trim())) {
		if (!entry) continue;
		const [ip = "", size, ...rest] = entry.split("/");
		const version = isIP(ip);
		const longest = version === 6 ? 128 : 32;
		// Checked strictly: reading "203.0.113.7/" as "/0" would let everyone in.
		if (!version || rest.length > 0 || (size !== undefined && !(/^\d+$/.test(size) && Number(size) <= longest))) {
			throw new Error(`"${entry}" in ALLOWED_IPS is not an IP address or range`);
		}
		allowed.addSubnet(ip, size === undefined ? longest : Number(size), version === 6 ? "ipv6" : "ipv4");
	}
	const version = isIP(address);
	return version !== 0 && allowed.check(address, version === 6 ? "ipv6" : "ipv4");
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
