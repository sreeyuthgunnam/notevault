# NoteVault: one-command entry points.   Run `make help`.
PY ?= python3

.PHONY: help install run-vulnerable run-secure up down test exploits lint sast \
        deps-audit c-demo c-fuzz report all clean

help:
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  make %-16s %s\n", $$1, $$2}'

install: ## Install Python dependencies (+ dev tools)
	$(PY) -m pip install -r requirements-dev.txt semgrep

run-vulnerable: ## Run the vulnerable build on http://127.0.0.1:5001
	$(PY) -m vulnerable.app

run-secure: ## Run the secure build on http://127.0.0.1:5002
	$(PY) -m secure.app

up: ## Run both builds in Docker (ports 5001 / 5002)
	docker compose up --build

down: ## Stop the Docker containers
	docker compose down --volumes

test: ## Unit + integration + fuzz tests with coverage (secure build)
	$(PY) -m pytest --cov --cov-report=term-missing --cov-report=html

exploits: ## Attack both builds and print the scoreboard
	$(PY) -m exploits.run_all --report docs/results/exploit-results.md

lint: ## Ruff lint + format check
	ruff check . && ruff format --check .

sast: ## Bandit + custom Semgrep rules (+ rule unit tests)
	bandit -r secure -ll
	semgrep --metrics=off --test semgrep-rules/
	semgrep --metrics=off --config semgrep-rules/notevault.yml vulnerable secure

deps-audit: ## pip-audit both dependency sets
	pip-audit -r requirements.txt
	-pip-audit -r vulnerable/requirements.txt

c-demo: ## Buffer overflow demo: vulnerable / hardened / fixed
	$(MAKE) -C memory-c demo test hardening

c-fuzz: ## Fuzz the vulnerable and fixed C parsers
	$(MAKE) -C memory-c fuzz-vuln fuzz-fixed FUZZTIME=30

all: lint test exploits sast c-demo ## Everything CI runs (minus Docker)

clean:
	rm -rf .pytest_cache .hypothesis .ruff_cache htmlcov .coverage coverage.xml
	$(MAKE) -C memory-c clean
