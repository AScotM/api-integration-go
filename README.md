# API Integration Go 2.0

Read-only diagnostics for HTTP transport, with explicit REST write methods when requested. GPLv3; standard library only. Target Go 1.27; tested with Go 1.23.2.

## Build and test

```sh
go build -o api-integration-go main.go diagnostics.go
go test main.go diagnostics.go diagnostics_test.go
go vet main.go diagnostics.go
```

## Examples

```sh
./api-integration-go --format text GET /posts/1
./api-integration-go --pages 5 --page-size 20 GET /posts
./api-integration-go --deadline 30s --output report.json GET /posts/1
```

Options precede METHOD ENDPOINT. JSON is the default. Text mode summarizes single requests; pagination remains JSON. Output files always contain JSON and are created with mode 0600; use --force to replace an existing file. Environment variables API_TOKEN and API_KEY are preferred over command-line secrets. Set --base-url explicitly for authenticated requests. Plain HTTP with authentication or custom headers requires --allow-http-auth. Redirects are not followed. Query values are omitted from reported URLs; response bodies, path segments and server headers can still contain secrets. Do not publish reports without review.

The client limits individual bodies to 10 MiB and accepted aggregate pagination payloads to 64 MiB or one million items. These are payload limits, not exact heap limits. GET/HEAD retries cover selected HTTP statuses and transport timeouts. Retry-After accepts seconds and HTTP dates; delays above 30 seconds stop retrying. Overall deadline defaults to two minutes. HTTP trace values are elapsed milestones for the final successful response attempt, not additive phase durations. SHA-256 covers the received body after transport decoding.

Limitations: page-number array pagination only; no watch mode, cursor pagination, CSV or JSONL yet. Text display is a compact summary. Tests use local HTTP servers; live external services and Go 1.27 were not tested. No claim of complete secret redaction or security audit.
