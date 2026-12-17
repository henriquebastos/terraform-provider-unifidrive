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

fmt-check:
	@unformatted="$$(gofmt -s -l .)" || exit $$?; \
	if [ -n "$$unformatted" ]; then \
		echo "Files not formatted with gofmt -s:" >&2; \
		echo "$$unformatted" >&2; \
		exit 1; \
	fi

vet:
	go vet ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

fuzz-smoke:
	go test -run='^$$' -fuzz='^FuzzRedactJSON$$' -fuzztime=5s ./internal/client
	go test -run='^$$' -fuzz='^FuzzRedactErrorBody$$' -fuzztime=5s ./internal/client
	go test -run='^$$' -fuzz='^FuzzDigestAccessPolicy$$' -fuzztime=5s ./internal/drivecore
	go test -run='^$$' -fuzz='^FuzzDigestNFS$$' -fuzztime=5s ./internal/drivecore
	go test -run='^$$' -fuzz='^FuzzValidateSharedDriveName$$' -fuzztime=5s ./internal/drivecore
	go test -run='^$$' -fuzz='^FuzzValidateSnapshotPolicy$$' -fuzztime=5s ./internal/drivecore

check: fmt-check vet lint build test test-upgrade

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
		TF_BIN="$(TOFU)"; TF_HOST="registry.opentofu.org"; \
	elif [ -n "$(TERRAFORM)" ]; then \
		TF_BIN="$(TERRAFORM)"; TF_HOST="registry.terraform.io"; \
	else \
		echo "neither tofu nor terraform found in PATH" >&2; exit 1; \
	fi; \
	out="$$(mktemp)"; \
	trap 'rm -f "$$out"' EXIT; \
	TF_ACC_TERRAFORM_PATH="$$TF_BIN" TF_ACC_PROVIDER_HOST="$$TF_HOST" \
		go test -race -count=1 -v -run '^TestCLI' ./internal/provider/... >"$$out" 2>&1; \
	rc=$$?; \
	cat "$$out"; \
	if [ "$$rc" -ne 0 ]; then exit "$$rc"; fi; \
	if ! grep -q '^--- PASS: TestCLI' "$$out"; then \
		echo "error: zero TestCLI tests executed or passed" >&2; exit 1; \
	fi

# Read-only acceptance tests against a real NAS (never executes disposable writes):
#   - API key v2 inventory: UNIFIDRIVE_URL + UNIFIDRIVE_API_KEY
#     (or run directly: TF_ACC=1 go test -v -count=1 -run '^TestAccHardwareReadOnlyV2$' ./internal/provider/...)
#   - Local session v1 drives: UNIFIDRIVE_URL + UNIFIDRIVE_USERNAME + UNIFIDRIVE_PASSWORD
test-acc:
	@if [ -n "$(TOFU)" ]; then \
		TF_ACC=1 TF_ACC_TERRAFORM_PATH="$(TOFU)" TF_ACC_PROVIDER_HOST="registry.opentofu.org" \
			go test -v -count=1 -run '^(TestAccDrivesDataSource|TestAccHardwareReadOnlyV2)$$' -timeout 30m ./internal/provider/...; \
	elif [ -n "$(TERRAFORM)" ]; then \
		TF_ACC=1 TF_ACC_TERRAFORM_PATH="$(TERRAFORM)" TF_ACC_PROVIDER_HOST="registry.terraform.io" \
			go test -v -count=1 -run '^(TestAccDrivesDataSource|TestAccHardwareReadOnlyV2)$$' -timeout 30m ./internal/provider/...; \
	else \
		echo "neither tofu nor terraform found in PATH" >&2; exit 1; \
	fi

# Explicit opt-in disposable write acceptance test (requires UNIFIDRIVE_ACC_ALLOW_DISPOSABLE_WRITES=1
# and local session credentials; creates/cleans up a single tfacc_<8-hex> share only):
test-acc-disposable:
	@if [ -n "$(TOFU)" ]; then \
		TF_ACC=1 TF_ACC_TERRAFORM_PATH="$(TOFU)" TF_ACC_PROVIDER_HOST="registry.opentofu.org" \
			go test -v -count=1 -run '^TestAccHardwareDisposableV1$$' -timeout 20m ./internal/provider/...; \
	elif [ -n "$(TERRAFORM)" ]; then \
		TF_ACC=1 TF_ACC_TERRAFORM_PATH="$(TERRAFORM)" TF_ACC_PROVIDER_HOST="registry.terraform.io" \
			go test -v -count=1 -run '^TestAccHardwareDisposableV1$$' -timeout 20m ./internal/provider/...; \
	else \
		echo "neither tofu nor terraform found in PATH" >&2; exit 1; \
	fi

testacc: test-acc

probe:
	@if [ ! -d ./cmd/unifidrive-probe ]; then \
		echo "cmd/unifidrive-probe is not yet implemented" >&2; exit 1; \
	fi
	go run -ldflags "$(LDFLAGS)" ./cmd/unifidrive-probe $(PROBE_ARGS)

.PHONY: default build install lint generate docs fmt fmt-check vet vuln fuzz-smoke check test test-tofu test-tf test-upgrade test-acc test-acc-disposable testacc probe
