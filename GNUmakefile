TOFU      ?= $(shell command -v tofu 2>/dev/null)
TERRAFORM ?= $(shell command -v terraform 2>/dev/null)
VERSION   ?= dev
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS   := -X main.version=$(VERSION) -X main.commit=$(COMMIT)

default: fmt lint build generate

build:
	go build -v -ldflags "$(LDFLAGS)" ./...

install: build
	go install -v -ldflags "$(LDFLAGS)" ./...

lint:
	golangci-lint run

generate:
	cd tools && go generate ./...

docs: generate

fmt:
	gofmt -s -w -e .

test:
	go test -race -count=1 -cover -timeout=300s ./...

test-tofu:
	@if [ -z "$(TOFU)" ]; then echo "tofu binary not found in PATH" >&2; exit 1; fi
	TF_ACC_TERRAFORM_PATH="$(TOFU)" TF_ACC_PROVIDER_HOST="registry.opentofu.org" \
		go test -race -count=1 -cover -timeout=300s ./...

test-tf:
	@if [ -z "$(TERRAFORM)" ]; then echo "terraform binary not found in PATH" >&2; exit 1; fi
	TF_ACC_TERRAFORM_PATH="$(TERRAFORM)" TF_ACC_PROVIDER_HOST="registry.terraform.io" \
		go test -race -count=1 -cover -timeout=300s ./...

test-upgrade:
	@if [ -n "$(TOFU)" ]; then \
		TF_ACC_TERRAFORM_PATH="$(TOFU)" TF_ACC_PROVIDER_HOST="registry.opentofu.org" \
			go test -race -count=1 -v -run '^TestCLI' ./internal/provider/...; \
	elif [ -n "$(TERRAFORM)" ]; then \
		TF_ACC_TERRAFORM_PATH="$(TERRAFORM)" TF_ACC_PROVIDER_HOST="registry.terraform.io" \
			go test -race -count=1 -v -run '^TestCLI' ./internal/provider/...; \
	else \
		echo "neither tofu nor terraform found in PATH" >&2; exit 1; \
	fi

# Read-only acceptance tests against a real NAS (needs UNIFIDRIVE_URL,
# UNIFIDRIVE_USERNAME and UNIFIDRIVE_PASSWORD).
test-acc:
	@if [ -n "$(TOFU)" ]; then \
		TF_ACC=1 TF_ACC_TERRAFORM_PATH="$(TOFU)" TF_ACC_PROVIDER_HOST="registry.opentofu.org" \
			go test -v -count=1 -run '^TestAcc' -timeout 30m ./internal/provider/...; \
	elif [ -n "$(TERRAFORM)" ]; then \
		TF_ACC=1 TF_ACC_TERRAFORM_PATH="$(TERRAFORM)" TF_ACC_PROVIDER_HOST="registry.terraform.io" \
			go test -v -count=1 -run '^TestAcc' -timeout 30m ./internal/provider/...; \
	else \
		echo "neither tofu nor terraform found in PATH" >&2; exit 1; \
	fi

testacc: test-acc

probe:
	@if [ ! -d ./cmd/unifidrive-probe ]; then \
		echo "cmd/unifidrive-probe is not yet implemented" >&2; exit 1; \
	fi
	go run -ldflags "$(LDFLAGS)" ./cmd/unifidrive-probe $(PROBE_ARGS)

.PHONY: default build install lint generate docs fmt test test-tofu test-tf test-upgrade test-acc testacc probe
