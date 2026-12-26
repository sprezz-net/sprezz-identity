# syntax=docker/dockerfile:1

# Build stage. The generated code (sqlc, templ, mocks) and the compiled stylesheet are committed, so nothing here runs a
# generator and the build needs no tool besides Go. The module version is the one go.mod asks for.
FROM golang:1.27-alpine AS build
WORKDIR /src

# Dependencies first, so that this layer is reused until go.mod or go.sum change.
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# A static binary: no cgo, no libc. Migrations and web assets are embedded in it.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sprezz-identity ./cmd/sprezz-identity

# Run stage. Distroless static has no shell and no package manager, and runs as a user that is not root.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/sprezz-identity /sprezz-identity

# The server listens on PORT (default 8080) and speaks plain http: a reverse proxy ends TLS (blueprint 8.9).
# Configuration comes from the environment (see the blueprint): POSTGRES_* or DATABASE_URL, and SPREZZ_MASTER_KEY.
# The profile is production unless APP_ENV says otherwise. No secret is set here.
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/sprezz-identity"]
