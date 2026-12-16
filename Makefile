PLATFORM ?= linux/amd64
REGISTRY ?=
COMMIT := $(shell git rev-parse --short HEAD)$(shell [ -z "$$(git status --porcelain --untracked-files=no)" ] || echo -dirty)
VERSION := $(shell git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null | sed 's/^v//')
TAG := $(if $(and $(VERSION),$(filter-out %-dirty,$(COMMIT))),$(VERSION),$(COMMIT))
NAME := update-scanner
IMAGE := $(if $(REGISTRY),$(REGISTRY)/)$(NAME):$(TAG)

.PHONY: venv lint format test image image-name push

venv:
	python3 -m venv .venv
	.venv/bin/pip install -q pytest==9.2.0 ruff==0.17.6

lint:
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .
	bash -n host/update-scanner-feed host/update-scanner-ssh

format:
	.venv/bin/ruff check --fix .
	.venv/bin/ruff format .

test:
	.venv/bin/pytest -q

image:
	@[ "$(SKIP_TESTS)" = "1" ] || $(MAKE) --no-print-directory lint test
	docker build --pull --no-cache-filter runtime --platform $(PLATFORM) -f docker/Dockerfile -t $(IMAGE) .
	@echo $(IMAGE)

image-name:
	@echo $(IMAGE)

push:
	@case "$(TAG)" in *-dirty) echo "Refusing to push a dirty build: commit first" >&2; exit 1;; esac
	@[ -n "$(REGISTRY)" ] || { echo "Set REGISTRY=<host>" >&2; exit 1; }
	docker push $(IMAGE)
