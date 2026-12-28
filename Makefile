# Variables
BINARY_NAME=sprezz-identity

COVERAGE_FILE=coverage.out
# The share of statements the tests must reach (cover-check). Raise it when the coverage has grown; never lower it to get a
# change through.
COVERAGE_MIN?=80
# What is measured: every package's tests against all of the code (-coverpkg), as Sonar reads it, and not the generated code
# (templ, sqlc, minimock), which no test is for.
COVER_PKGS=./internal/...,./cmd/...
COVER_EXCLUDE=_templ\.go|/portmock/|/postgres/db/|_mock\.go

SQL_QUERIES=$(wildcard internal/adapters/out/postgres/query/*.sql)
SQL_SCHEMA=$(wildcard internal/adapters/out/postgres/migrations/*.sql)
SQLC_SOURCES=$(SQL_SCHEMA) $(SQL_QUERIES)
SQLC_TIMESTAMP=internal/adapters/out/postgres/db/.sqlc.gen.timestamp
SQLC_CONFIG=sqlc.yaml

TEMPL_SOURCES=$(shell find internal/views -name "*.templ")
TEMPL_TIMESTAMP=internal/views/.templ.gen.timestamp

CSS_INPUT=internal/views/assets/src/input.css
CSS_OUTPUT=internal/views/assets/static/app.css
CSS_SOURCES=$(CSS_INPUT) $(TEMPL_SOURCES)

MOCK_SOURCES=$(wildcard internal/domain/port/*.go) internal/domain/port/portmock/gen.go
MOCK_TIMESTAMP=internal/domain/port/portmock/.mock.gen.go.timestamp

# Include the environment file and export its variables to the shell session
-include .env
export

.PHONY: all tidy sqlc-check css-gen css-watch fmt lint test cover cover-check clean run build

# Default target runs code generation and verification to guarantee a pristine repository state
all: tidy sqlc-gen templ-gen css-gen mock-gen fmt lint test

## tidy: Run go mod tidy to add missing and prune unused modules
tidy:
	@echo "=> Optimizing go.mod and go.sum..."
	go mod tidy

## sqlc-gen: Compile SQL schema definitions and annotations into type-safe Go source code
$(SQLC_TIMESTAMP): $(SQLC_SOURCES)
	@echo "=> Compiling query layer using sqlc code generator..."
	@if command -v sqlc > /dev/null; then \
		sqlc generate; \
	else \
		echo "ERROR: sqlc command not found. Install it via 'brew install sqlc'."; \
		exit 1; \
	fi
	@touch $(SQLC_TIMESTAMP)

sqlc-gen: $(SQLC_TIMESTAMP)

## sqlc-check: Validate that generated database files are perfectly synced with queries on disk
sqlc-check:
	@echo "=> Verifying sqlc generation up-to-date state..."
	@if command -v sqlc > /dev/null; then \
		sqlc diff; \
	else \
		echo "ERROR: sqlc command not found. Run 'brew install sqlc'."; \
		exit 1; \
	fi

## templ-gen: Compile templ templates into Go source code
$(TEMPL_TIMESTAMP): $(TEMPL_SOURCES)
	@echo "=> Compiling templ templates..."
	@if command -v templ > /dev/null; then \
		templ generate; \
	else \
		echo "ERROR: templ command not found. Install it via 'go install github.com/a-h/templ/cmd/templ@latest'"; \
		exit 1; \
	fi
	@touch $(TEMPL_TIMESTAMP)

templ-gen: $(TEMPL_TIMESTAMP)

## css-gen: Compile the Tailwind stylesheet that is embedded into the binary (run whenever a template changes)
$(CSS_OUTPUT): $(CSS_SOURCES)
	@echo "=> Compiling Tailwind stylesheet..."
	@if command -v tailwindcss > /dev/null; then \
		tailwindcss -i $(CSS_INPUT) -o $(CSS_OUTPUT) --minify; \
	else \
		echo "ERROR: tailwindcss not found. Install it via 'brew install tailwindcss'."; \
		exit 1; \
	fi

css-gen: $(CSS_OUTPUT)

## css-watch: Rebuild the stylesheet on every template change while developing
css-watch:
	tailwindcss -i $(CSS_INPUT) -o $(CSS_OUTPUT) --watch

## mock-gen: Generate type-safe mocks for domain ports using minimock
$(MOCK_TIMESTAMP): $(MOCK_SOURCES)
	@echo "=> Generating port mocks using minimock..."
	go generate -run="go run" ./internal/domain/port/portmock/gen.go
	@touch $(MOCK_TIMESTAMP)

mock-gen: $(MOCK_TIMESTAMP)

## fmt: Automatically format all code files according to standard styles
fmt:
	@echo "=> Formatting source tree code..."
	go fmt ./...

## lint: Execute the golangci-lint engine for architectural validations
lint:
	@echo "=> Running golangci-lint audit tree checks..."
	@if command -v golangci-lint > /dev/null; then \
		golangci-lint run ./...; \
	else \
		echo "ERROR: golangci-lint is not installed. Run 'brew install golangci-lint'."; \
		exit 1; \
	fi

## test: Run the entire unit and integration testing harness suite
test: tidy sqlc-gen templ-gen css-gen mock-gen
	@echo "=> Running all package test specifications..."
	@if command -v gotestsum > /dev/null; then \
		gotestsum --format-hide-empty-pkg -- ./... -count=1 -v -race; \
	else \
		echo "ERROR: gotestsum is not installed. Run 'brew install gotestsum'."; \
		exit 1; \
	fi

## cover: Report the coverage and open it in the browser. Set SPREZZ_TEST_DATABASE_URL, or the Postgres tests are skipped and
## the number is far lower than CI's.
cover: tidy sqlc-gen templ-gen css-gen mock-gen
	@echo "=> Capturing cross-package test coverage statistics..."
	@if command -v gotestsum > /dev/null; then \
		gotestsum --format-hide-empty-pkg -- ./... -count=1 -coverpkg=$(COVER_PKGS) -coverprofile=$(COVERAGE_FILE); \
	else \
		echo "ERROR: gotestsum is not installed. Run 'brew install gotestsum'."; \
		exit 1; \
	fi
	@grep -v -E "$(COVER_EXCLUDE)" $(COVERAGE_FILE) > $(COVERAGE_FILE).tmp || true
	@mv $(COVERAGE_FILE).tmp $(COVERAGE_FILE)
	@echo "=> Detailed statement summary matrix:"
	go tool cover -func=$(COVERAGE_FILE)
	@echo "=> Opening interactive coverage visualization in your web browser..."
	go tool cover -html=$(COVERAGE_FILE)

## cover-check: Fail when the coverage is under COVERAGE_MIN (default 80). It needs the Postgres tests: without them the number
## is about 10 points lower and says nothing, so it refuses to run rather than report that.
cover-check:
	@if [ -z "$$SPREZZ_TEST_DATABASE_URL" ]; then \
		echo "ERROR: cover-check needs SPREZZ_TEST_DATABASE_URL: without the Postgres tests the coverage is not comparable."; \
		echo "       Use 'make cover' for a report without it."; \
		exit 1; \
	fi
	@echo "=> Measuring the coverage of all the code against the tests of every package..."
	@go test ./... -count=1 -coverpkg=$(COVER_PKGS) -coverprofile=$(COVERAGE_FILE) > $(COVERAGE_FILE).log 2>&1 \
		|| { cat $(COVERAGE_FILE).log; rm -f $(COVERAGE_FILE).log; echo "ERROR: the tests failed, so there is no coverage to check"; exit 1; }
	@rm -f $(COVERAGE_FILE).log
	@grep -v -E "$(COVER_EXCLUDE)" $(COVERAGE_FILE) > $(COVERAGE_FILE).tmp
	@mv $(COVERAGE_FILE).tmp $(COVERAGE_FILE)
	@total=$$(go tool cover -func=$(COVERAGE_FILE) | awk '/^total:/ {sub("%", "", $$NF); print $$NF}'); \
	if [ -z "$$total" ]; then echo "ERROR: no coverage total could be read"; exit 1; fi; \
	if awk -v t="$$total" -v m="$(COVERAGE_MIN)" 'BEGIN { exit !(t+0 >= m+0) }'; then \
		echo "=> Coverage $$total% (floor $(COVERAGE_MIN)%)"; \
	else \
		echo "ERROR: coverage $$total% is under the floor of $(COVERAGE_MIN)%"; \
		go tool cover -func=$(COVERAGE_FILE) | awk '{c=$$NF; sub("%", "", c); if (c+0 < 60 && $$1 != "total:") print}' | sort -t: -k1,1 | head -30; \
		exit 1; \
	fi

## build: Compile the core program binary into a transport target
build: tidy sqlc-gen templ-gen css-gen
	@echo "=> Building system production binary..."
	go build -o $(BINARY_NAME) cmd/sprezz-identity/main.go

## run: Build and launch the multi-tenant application container engine immediately
run: build
	@echo "=> Bootstrapping Sprezz Identity server runtime..."
	./$(BINARY_NAME)

## clean: Evict transient profiling outputs and temporary compiled targets
clean:
	@echo "=> Evicting build targets and coverage profiles..."
	go clean -cache
	rm -f $(BINARY_NAME)
	rm -f $(SQLC_TIMESTAMP) $(TEMPL_TIMESTAMP) $(MOCK_TIMESTAMP)
	rm -f $(COVERAGE_FILE)
