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
					REPORT_PASSWORD: "test-password",
				},
			},
		}),
	],
});
