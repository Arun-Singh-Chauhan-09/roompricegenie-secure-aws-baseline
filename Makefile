.PHONY: help test lint tf-check scan evidence access-review image

help:  ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

test:  ## unit tests (app, scripts, Lambda)
	pytest

lint:  ## ruff lint + format check
	ruff check . && ruff format --check .

tf-check:  ## terraform fmt + validate without a backend
	terraform -chdir=terraform fmt -check -recursive
	terraform -chdir=terraform init -backend=false -input=false
	terraform -chdir=terraform validate

scan:  ## local security scans (needs checkov, gitleaks, semgrep)
	checkov --directory . --config-file .checkov.yaml
	gitleaks git --redact .
	semgrep scan --config p/python --config p/terraform --error --metrics=off

evidence:  ## ISO 27001 evidence report for the current AWS account
	python scripts/evidence_collector.py --out evidence

access-review:  ## quarterly IAM access review
	python scripts/access_review.py --max-age 90 --out access-review.md

image:  ## build and scan the API image
	docker build -t pricing-api:local app
	trivy image --severity CRITICAL --ignore-unfixed pricing-api:local
