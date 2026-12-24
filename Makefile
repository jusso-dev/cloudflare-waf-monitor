.DEFAULT_GOAL := help
.PHONY: help setup up down restart reload status logs check test-alert clean

help: ## Show this help
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

setup: ## Fill in .env, validate and start (interactive)
	@./setup.sh

up: ## Start the stack
	docker compose up -d

down: ## Stop the stack and keep its data
	docker compose down

restart: ## Restart every container
	docker compose restart

reload: ## Apply edits to Prometheus rules and alertmanager.yml
	docker compose kill --signal HUP prometheus
	docker compose restart alertmanager

status: ## Show container health
	docker compose ps

logs: ## Follow the logs from every container
	docker compose logs --follow --tail 100

check: ## Validate every config file (no token needed)
	@./scripts/check.sh

test-alert: ## Send a test alert to your notification channels
	@./test-alert.sh

clean: ## Stop the stack and DELETE all stored metrics and Grafana data
	@printf 'This deletes all stored metrics, silences and Grafana data. Type "yes" to continue: '; \
	read -r reply; [ "$$reply" = yes ] || { echo "Cancelled."; exit 1; }
	docker compose down --volumes
