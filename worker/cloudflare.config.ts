import { bindings, defineConfig, triggers } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const name = process.env.WORKER_NAME ?? "cloudflare-waf-report";

export default defineConfig({
	worker: {
		name,
		compatibilityDate: "2026-12-17",
		compatibilityFlags: ["nodejs_compat"],
		entrypoint,
		previewUrls: false,
		observability: { logs: { enabled: true } },

		// When to send the report. Cron times are always UTC: 21:00 UTC is 7 am in
		// Brisbane. For a weekly report, use "0 21 * * 1" and set REPORT_HOURS to 168.
		triggers: [triggers.scheduled({ schedule: process.env.SCHEDULE ?? "0 21 * * *" })],

		// To keep your own values out of this file, set environment variables with the
		// same names when you deploy.
		env: {
			// Whose report this is, such as "Example Pty Ltd". Shown in the subject and title.
			REPORT_NAME: bindings.text(process.env.REPORT_NAME ?? ""),
			// How many hours each report covers. Cloudflare keeps 31 days of events,
			// and the report also reads the period before, so the most is 360.
			REPORT_HOURS: bindings.text(process.env.REPORT_HOURS ?? "24"),
			// Time zone for the dates in the report, such as "Australia/Sydney".
			TIME_ZONE: bindings.text(process.env.TIME_ZONE ?? "UTC"),
			// How many firewall events to read, in total, to find which rules matched on
			// zones on the Free plan. The default keeps within the CPU time of the Workers
			// Free plan. On Workers Paid you can raise it, for example to 100000.
			MAX_EVENTS: bindings.text(process.env.MAX_EVENTS ?? "3000"),

			EMAIL: bindings.sendEmail(),
			// Past results. Created on the first deploy, one database for each Worker.
			HISTORY: bindings.d1({ name }),

			// Set these in .env. See .env.example.
			CF_API_TOKEN: bindings.secret(),
			EMAIL_FROM: bindings.secret(),
			EMAIL_TO: bindings.secret(),
			ALLOWED_IPS: bindings.secret(),
			ABUSEIPDB_API_KEY: bindings.secret(),
			SHODAN_API_KEY: bindings.secret(),
			INTEL_NAME: bindings.secret(),
			INTEL_URL: bindings.secret(),
			INTEL_KEY: bindings.secret(),
		},
	},
});
