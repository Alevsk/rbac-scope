# ============================================================================
# rbac-scope Makefile
# ============================================================================
# This Makefile provides commands for building, testing, and releasing rbac-scope.
# Run `make` or `make help` to see available targets.
# ============================================================================

.DEFAULT_GOAL := help

.PHONY: all build build-cross clean test test-race test-coverage test-coverage-report \
        cover fmt lint docker docker-build docker-push docker-buildx \
        install-deps deps dev-setup run version help

# ============================================================================
# Variables
# ============================================================================

# Binary configuration
BINARY_NAME     := rbac-scope
BUILD_DIR       := bin
CMD_PATH        := ./cmd/rbac-scope

# Version information (can be overridden by CI)
VERSION         ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT_HASH     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIMESTAMP ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

# Docker configuration
DOCKER_REGISTRY ?= docker.io
DOCKER_OWNER    ?= alevsk
DOCKER_IMAGE    ?= $(DOCKER_REGISTRY)/$(DOCKER_OWNER)/$(BINARY_NAME)

# Docker build platforms for multi-arch builds
DOCKER_PLATFORMS ?= linux/amd64,linux/arm64

# Go configuration
GO              := go
GOFMT           := gofmt
GOFILES         := $(shell find . -name '*.go' -not -path './vendor/*')
GO_VERSION      ?= $(shell $(GO) version | cut -d ' ' -f 3 | sed 's/go//')

# Build flags
LDFLAGS := -ldflags "\
    -X main.version=$(VERSION) \
    -X main.commit=$(COMMIT_HASH) \
    -X main.date=$(BUILD_TIMESTAMP)"

# Target platforms for cross-compilation
TARGET_PLATFORMS := \
    linux/amd64 \
    linux/arm64 \
    darwin/amd64 \
    darwin/arm64 \
    windows/amd64

# ============================================================================
# Default Target
# ============================================================================

help: ## Show this help message
	@echo ''
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Targets:'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-25s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo ''

# ============================================================================
# Build Targets
# ============================================================================

all: clean install-deps fmt lint test build ## Run full build pipeline (clean, deps, fmt, lint, test, build)

build: ## Build the binary for current platform
	@echo "Building $(BINARY_NAME) for GOOS=$(GOOS) GOARCH=$(GOARCH) VERSION=$(VERSION) "
	@mkdir -p $(BUILD_DIR)
	$(GO) build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)$(OUTPUT_SUFFIX)$(EXE_EXT) $(CMD_PATH)

build-cross: ## Cross-compile for all target platforms
	@echo "Starting cross-compilation for version $(VERSION)..."
	$(foreach platform,$(TARGET_PLATFORMS), \
		$(eval GOOS := $(word 1,$(subst /, ,$(platform)))) \
		$(eval GOARCH := $(word 2,$(subst /, ,$(platform)))) \
		$(eval OUTPUT_SUFFIX := -$(GOOS)-$(GOARCH)) \
		$(eval EXE_EXT := $(if $(findstring windows,$(GOOS)),.exe,)) \
		CGO_ENABLED=0 make build GOOS=$(GOOS) GOARCH=$(GOARCH) OUTPUT_SUFFIX=$(OUTPUT_SUFFIX) EXE_EXT=$(EXE_EXT) VERSION=$(VERSION) || exit 1; \
	)
	@echo "Cross-compilation finished."
	@ls -la $(BUILD_DIR)/

run: build ## Build and run the binary
	@echo "Running $(BINARY_NAME)..."
	@./$(BUILD_DIR)/$(BINARY_NAME)

version: ## Display version information
	@echo "Version:    $(VERSION)"
	@echo "Commit:     $(COMMIT_HASH)"
	@echo "Build Time: $(BUILD_TIMESTAMP)"
	@echo "Go Version: $(GO_VERSION)"

# ============================================================================
# Test Targets
# ============================================================================

test: ## Run tests with verbose output
	$(GO) test -v ./...

test-race: ## Run tests with race detector
	$(GO) test -race -v ./...

test-coverage: ## Run tests with coverage report
	$(GO) test ./... -coverprofile=coverage.out -covermode=atomic

test-coverage-report: test-coverage ## Generate and display coverage report
	$(GO) tool cover -func=coverage.out

cover: test-coverage ## Generate HTML coverage report
	$(GO) tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

# ============================================================================
# Code Quality Targets
# ============================================================================

fmt: ## Format Go source files
	@echo "Formatting code..."
	@$(GOFMT) -s -w $(GOFILES)

lint: ## Run golangci-lint
	@echo "Running linter..."
	golangci-lint run --timeout=5m ./...

# ============================================================================
# Docker Targets
# ============================================================================

docker: docker-build ## Build Docker image (alias for docker-build)

docker-build: ## Build Docker image for current platform
	@echo "Building Docker image $(DOCKER_IMAGE):$(VERSION)..."
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT_HASH) \
		--build-arg BUILD_TIME=$(BUILD_TIMESTAMP) \
		-t $(DOCKER_IMAGE):$(VERSION) \
		-t $(DOCKER_IMAGE):latest \
		.

docker-push: ## Push Docker image to registry
	@echo "Pushing Docker image $(DOCKER_IMAGE):$(VERSION)..."
	docker push $(DOCKER_IMAGE):$(VERSION)
	docker push $(DOCKER_IMAGE):latest

docker-buildx: ## Build and push multi-arch Docker image using buildx
	@echo "Building multi-arch Docker image for platforms: $(DOCKER_PLATFORMS)..."
	docker buildx build \
		--platform $(DOCKER_PLATFORMS) \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT_HASH) \
		--build-arg BUILD_TIME=$(BUILD_TIMESTAMP) \
		-t $(DOCKER_IMAGE):$(VERSION) \
		-t $(DOCKER_IMAGE):latest \
		--push \
		.

docker-buildx-local: ## Build Docker image for current platform using buildx (no push)
	@echo "Building Docker image for current platform using buildx..."
	docker buildx build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT_HASH) \
		--build-arg BUILD_TIME=$(BUILD_TIMESTAMP) \
		-t $(DOCKER_IMAGE):$(VERSION) \
		-t $(DOCKER_IMAGE):latest \
		--load \
		.

# ============================================================================
# Dependency Management
# ============================================================================

deps: ## Download and verify Go module dependencies
	@echo "Downloading dependencies..."
	$(GO) mod download
	$(GO) mod verify
	$(GO) mod tidy

install-deps: deps ## Install dependencies and development tools
	@echo "Installing development tools..."
	$(GO) install github.com/golangci/golangci-lint/cmd/golangci-lint@latest

dev-setup: install-deps ## Setup complete development environment
	@echo "Development environment setup complete."
	@echo ""
	@echo "Installed tools:"
	@echo "  - golangci-lint: $(shell which golangci-lint 2>/dev/null || echo 'not found')"
	@echo ""
	@echo "Run 'make help' to see available commands."

# ============================================================================
# Cleanup
# ============================================================================

clean: ## Remove build artifacts and generated files
	@echo "Cleaning..."
	$(GO) clean
	rm -rf $(BUILD_DIR)
	rm -f coverage.out coverage.html coverage.txt coverage.xml

# ============================================================================
# CI/CD Helpers
# ============================================================================

.PHONY: ci
ci: install-deps fmt lint test build ## Run CI pipeline (deps, fmt, lint, test, build)
	@echo "CI pipeline completed successfully."

.PHONY: release-build
release-build: clean install-deps fmt lint test build-cross ## Full release build pipeline
	@echo "Release build completed."
	@ls -la $(BUILD_DIR)/
