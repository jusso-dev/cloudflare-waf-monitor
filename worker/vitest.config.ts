import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
	plugins: [
		cloudflareTest({
			config: true,
			miniflare: {
				// Stand-ins for the secrets. These win over any local .env file.
				bindings: {
					CF_API_TOKEN: "test-token",
					EMAIL_FROM: "reports@example.com",
					EMAIL_TO: "you@example.com",
					ALLOWED_IPS: "203.0.113.7",
					ABUSEIPDB_API_KEY: "",
					SHODAN_API_KEY: "",
					INTEL_NAME: "",
					INTEL_URL: "",
					INTEL_KEY: "",
				},
			},
		}),
	],
});
