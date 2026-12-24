import { type Message, renderFailure, renderReport } from "./render.ts";
import { buildReport } from "./report.ts";

export default {
	// Runs on the schedule in cloudflare.config.ts.
	async scheduled(controller, env) {
		await sendReport(env, new Date(controller.scheduledTime));
	},

	// GET / shows a fresh report. POST /send emails one now.
	async fetch(request, env) {
		if (!(await isAuthorised(request, env.REPORT_PASSWORD))) {
			return page("Password required", 401, { "WWW-Authenticate": 'Basic realm="Cloudflare security report", charset="UTF-8"' });
		}

		const { pathname, origin } = new URL(request.url);
		try {
			if (pathname === "/" && request.method === "GET") {
				const { html } = await createReport(env, new Date());
				return page(html.replace("</body>", `${SEND_BUTTON}</body>`));
			}
			if (pathname === "/send" && request.method === "POST") {
				// Browsers attach the saved password to requests from any site, so
				// only accept this from the report page itself or a command line.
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

/** Checks HTTP Basic credentials. Any user name is accepted. */
async function isAuthorised(request: Request, password: string): Promise<boolean> {
	if (!password) return false;
	const [scheme, encoded] = (request.headers.get("Authorization") ?? "").split(" ");
	if (scheme?.toLowerCase() !== "basic" || !encoded) return false;
	let credentials: string;
	try {
		credentials = new TextDecoder().decode(Uint8Array.from(atob(encoded), (character) => character.charCodeAt(0)));
	} catch {
		return false;
	}
	// Comparing hashes keeps the check constant-time whatever the length.
	const hash = (value: string) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
	const given = credentials.slice(credentials.indexOf(":") + 1);
	return crypto.subtle.timingSafeEqual(await hash(given), await hash(password));
}

function page(body: string, status = 200, headers: Record<string, string> = {}): Response {
	return new Response(body, {
		status,
		headers: {
			"Content-Type": "text/html; charset=utf-8",
			"Cache-Control": "no-store",
			"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
			// Not "no-referrer": that would blank the Origin header /send relies on.
			"Referrer-Policy": "same-origin",
			"X-Content-Type-Options": "nosniff",
			...headers,
		},
	});
}

function logError(message: string, error: unknown) {
	console.error(JSON.stringify({ message, error: error instanceof Error ? error.message : String(error) }));
}
