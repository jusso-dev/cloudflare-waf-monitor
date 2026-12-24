import { bindings, defineConfig, triggers } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
	worker: {
		name: "cloudflare-waf-report",
		compatibilityDate: "2026-12-17",
		compatibilityFlags: ["nodejs_compat"],
		entrypoint,
		previewUrls: false,
		observability: { logs: { enabled: true } },

		// When to send the report. Cron times are always UTC: 21:00 UTC is 7 am in
		// Brisbane. For a weekly report, use "0 21 * * 1" and set REPORT_HOURS to 168.
		triggers: [triggers.scheduled({ schedule: "0 21 * * *" })],

		env: {
			// How many hours each report covers. Cloudflare keeps 31 days of events,
			// and the report also reads the period before, so the most is 360.
			REPORT_HOURS: bindings.text("24"),
			// Time zone for the dates in the report, such as "Australia/Sydney".
			TIME_ZONE: bindings.text("UTC"),
			// How many events to read, in total, from zones on the Free plan. The default
			// keeps within the CPU time of the Workers Free plan. On Workers Paid you can
			// raise it, for example to 100000.
			MAX_EVENTS: bindings.text("3000"),

			EMAIL: bindings.sendEmail(),

			// Set these in .env. See .env.example.
			CF_API_TOKEN: bindings.secret(),
			EMAIL_FROM: bindings.secret(),
			EMAIL_TO: bindings.secret(),
			ALLOWED_IPS: bindings.secret(),
		},
	},
});
