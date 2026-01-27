# Build stage - use the build platform for compilation
FROM --platform=$BUILDPLATFORM golang:1.24.3-alpine AS builder

# Build arguments for version information
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown

# Target platform args (automatically set by buildx)
ARG TARGETOS
ARG TARGETARCH

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache make git

# Copy only the necessary files for dependency installation
COPY go.mod go.sum ./
RUN go mod download

# Copy the rest of the source code
COPY . .

# Build the application with cross-compilation
# CGO_ENABLED=0 for static binary, GOOS/GOARCH for target platform
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_TIME}" \
    -o bin/rbac-scope ./cmd/rbac-scope

# Final stage
FROM alpine:3.19

WORKDIR /app

# Add labels for container metadata
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
LABEL org.opencontainers.image.title="rbac-scope"
LABEL org.opencontainers.image.description="Kubernetes RBAC policy analyzer"
LABEL org.opencontainers.image.version="${VERSION}"
LABEL org.opencontainers.image.revision="${COMMIT}"
LABEL org.opencontainers.image.created="${BUILD_TIME}"
LABEL org.opencontainers.image.source="https://github.com/Alevsk/rbac-scope"

# Install runtime dependencies
RUN apk add --no-cache ca-certificates

# Copy the binary from builder
COPY --from=builder /app/bin/rbac-scope /app/rbac-scope

# Set the entry point
ENTRYPOINT ["/app/rbac-scope"]
