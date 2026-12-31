# otel

OpenTelemetry traces, metrics, and structured logs for Go services. Disabled by default (zero overhead). Set `OTEL_EXPORTER_OTLP_ENDPOINT` to enable OTLP/HTTP export.

## Getting started

`Bootstrap` wires logging, traces, and metrics in one call and sets the slog default. That is all most services need.

### HTTP service

```go
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger, shutdown, err := otel.Bootstrap(ctx, otel.Config{ServiceName: "my-service"})
	if err != nil {
		logger.Warn("otel log bridge degraded", "err", err)
	}
	defer shutdown(context.Background())

	srv := &http.Server{
		Addr:    ":8080",
		Handler: otel.Handler(mux, "my-service"),
	}
	if err := otel.RunServer(ctx, srv, 5*time.Second, nil); err != nil {
		logger.Error("server stopped", "err", err)
		os.Exit(1)
	}
}
```

### Worker or CLI (no HTTP server)

```go
logger, shutdown, err := otel.Bootstrap(ctx, otel.Config{ServiceName: "my-worker"})
if err != nil {
	logger.Warn("otel log bridge degraded", "err", err)
}
defer shutdown(context.Background())
// ... run the worker loop; logs/traces/metrics flow automatically.
```

### Calling another service

The instrumented client propagates the trace context, so a downstream service's spans join the caller's trace. A plain `http.Client` leaves both sides with spans that are never linked.

```go
client := otel.HTTPClient()              // or otel.Transport(base) to wrap a custom RoundTripper
resp, err := client.Do(req.WithContext(ctx))
```

### Deploy

Export starts when the deployment sets the OTLP endpoint. In Kubernetes that is an env var pointing at the collector service:

```yaml
env:
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: http://otel-collector.<namespace>.svc:4318
```

Without it the instrumentation is a noop: spans are created and discarded, and nothing reaches a backend. Importing the package and setting the variable are both required for a service to be observable.

### Go runtime metrics

With export on, the metrics include the Go runtime's, with no code in the service: `go.memory.used`, `go.memory.limit` (when a limit is set), `go.memory.allocated`, `go.memory.allocations`, `go.memory.gc.goal`, `go.goroutine.count`, `go.processor.limit`, `go.config.gogc`, and the `go.schedule.duration` histogram, under the OpenTelemetry semantic-convention names. They are read on each 30-second collection and stop with the shutdown. Without an endpoint, or with `OTEL_SDK_DISABLED=true`, they are not started.

## Functions

- `Bootstrap(ctx, Config)`: one-call logs + traces + metrics; sets slog default; returns a combined shutdown. Noop export when the endpoint is unset.
- `RunServer(ctx, srv, timeout, preShutdown)`: runs an `http.Server` and shuts it down gracefully when ctx is cancelled. Caller owns signals and handler wrapping.
- `Version(override)`: resolves a version string from the override, then build info (module version or short VCS revision), then `"dev"`.
- `Replica()`: resolves a replica label from `POD_NAME`, `HOSTNAME`, or the OS hostname.
- `Transport(base)` / `HTTPClient()`: instrument an outbound `http.Client` and propagate the trace context. A client span's `url.full` holds the scheme, host and path, never the query or the fragment.
- `Setup(ctx, name, version)`: lower-level traces + metrics only (used by `Bootstrap`), the Go runtime's metrics among them.
- `SetupLogs(ctx, LogsConfig)`: lower-level logging only (used by `Bootstrap`).
- `Handler(h, operation, opts...)`: wraps an `http.Handler` with tracing/metrics and sets the `X-Trace-Id` response header. A server span holds the path of the request, never its query, which can carry a token or a sign-in code. The handler and the functions of the options get the request with its query.
- `TraceIDs(ctx)` / `LogAttrs(ctx)`: extract trace/span IDs for log correlation.
- `TelemetryProxy(prefix)`: same-origin relay for browser OTLP. Mount it and the SPA exports through your service instead of reaching the collector directly.

## Route names

`Handler` names each request by its route, so span names and metric labels
stay bounded: one series for `/v1/items/{id}`, not one per item. The route is
decided once, after the handler returns, and goes to `http.route` on the span
and on the request metrics (`http.server.request.duration`, and the body size
histograms of a service that turns them on), to the span name
(`GET /v1/items/{id}`), and to the `WithMetricsHook` callback. The first of
these that applies:

1. A route the handler recorded with `SetRoute(ctx, route)`.
2. The `WithRouteTemplate(fn)` result, when the option is set.
3. The pattern of a Go 1.22 `ServeMux` that matched the request, inside the
   handler or in front of `Handler`, method and host dropped.

Which one a service uses:

- A single `ServeMux`: nothing to configure.
- A route table the service can consult without serving the request, such as
  a hand-written router or `ServeMux.Handler`: `WithRouteTemplate`. `fn` runs
  before the handler, for the span name, and after it, so derive the route
  from the method, path and query rather than from state the handler sets. A
  mux inside the handler, typically a mount such as `/` or `/v1/`, never
  replaces the template.
- A router that learns the route only by serving the request, behind
  middleware that copies it (`r.WithContext`) or nested under another router:
  call `SetRoute(r.Context(), r.Pattern)` from each matched handler. The last
  call wins, which is the innermost router.

A request no route serves has no `http.route`, a span named by its method
alone, and `""` in the hook. Metrics and logs of a service's own that need a
value for it use `UnmatchedRoute` (`unmatched`), so every service counts those
requests under the same label.

Requests filtered by `WithSkip` record neither a span nor request metrics.

## Logging

Records emitted inside a span carry `trace_id` and `span_id` on both streams:
the OTLP bridge attaches span context structurally, and the local handler gets
the same two fields as attributes. Copy a `trace_id` out of `kubectl logs` and
it resolves in the backend.

Both depend on the call carrying the request context. What that means in
practice:

- Request-path logs (handlers, middleware, anything whose context derives from
  `r.Context()`) use the `*Context` variants: `slog.InfoContext(ctx, ...)`,
  `logger.ErrorContext(ctx, ...)`.
- Startup, shutdown, and background-loop logs stay plain. They have no request
  trace, and converting them adds noise.
- Work that outlives the request (queues, async pipelines) keeps correlation
  with `context.WithoutCancel(reqCtx)`.
- Where threading a context is disproportionate, append `LogAttrs(ctx)...` to
  a plain call instead. Prefer the `*Context` variants: they reach the OTLP
  bridge too, which `LogAttrs` cannot do.

Outbound HTTP follows the same rule: wrap `Transport` and build requests with
`http.NewRequestWithContext`, otherwise the trace ends at the hop.

## Who the call is for

`Bootstrap` installs a composite `TraceContext` + `Baggage` propagator, so W3C
Baggage rides every hop `Transport` makes and `Handler` receives. The producer
is [`pkg/provenance`](../provenance): the first service that verifies a
person's token calls `provenance.Stamp` once, and every service after it calls
`provenance.From` and never sets.

```go
ctx = provenance.Stamp(ctx, id, issuer, "code.latere.ai")               // the edge, once
logger.LogAttrs(ctx, slog.LevelInfo, "clone", provenance.Attrs(ctx)...) // every hop after
```

`initiator.sub`, `initiator.iss` and `entry` name the person the call is for
and the front door it came through, under the same three keys on a span, a log
line and an audit record. They are unauthenticated metadata: they grant
nothing, and a service still decides from the token it verified.

## Environment Variables

| Variable | Description |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP endpoint URL (required to enable export) |
| `OTEL_EXPORTER_OTLP_HEADERS` | Optional headers (e.g. `Authorization=Basic <base64>`) |
| `OTEL_TRACES_SAMPLER_ARG` | Head-sampling ratio for root spans, `0`–`1` (default `0.2`). `ParentBased`, so a sampled trace stays whole across services. Set `1.0` to sample everything. |
| `LATERE_ENV` | Deployment environment (`deployment.environment.name` resource attribute; defaults to `production`) |
| `POD_NAME` | Replica label (set from `metadata.name` in k8s) |
| `OTEL_SDK_DISABLED` | `true` turns every signal off even when an endpoint is set. Local logging keeps working. |
| `OTEL_GO_X_HTTP_METRICS_OPTIN` | HTTP metrics that are off by default, separated by commas: `http.server.request.body.size`, `http.server.response.body.size`, `http.client.request.body.size`, `http.client.active_requests`. |
| `OTEL_RESOURCE_ATTRIBUTES` | Extra resource attributes, `k=v,k=v`. Cannot override `service.name` or `service.version`, which come from `Config`. |
| `LATERE_TELEMETRY_PROXY_BYTES_PER_SEC` | Byte budget for the browser relay (default `65536`). `0` disables it. See below. |

## Browser telemetry

Browsers cannot reach an internal collector, and a public collector needs a
credential the browser must not hold. `TelemetryProxy` closes both: mount it on
a route of your own and the SPA posts there instead.

```go
mux.Handle("POST /v1/telemetry/", otel.TelemetryProxy("/v1/telemetry"))
```

The subpath is appended to the collector base, so `POST /v1/telemetry/v1/traces`
is forwarded to `{collector}/v1/traces`. Being same-origin it needs no CORS and
inherits your service's TLS and ingress controls. The relay adds
`OTEL_EXPORTER_OTLP_HEADERS` on the way out, so the credential stays server
side.

The route is anonymous by construction: a SPA exports spans before the user has
logged in, so there is no credential to demand and one shipped to the browser
would be public the moment it loaded. A byte budget bounds it instead. Requests
are capped at 1 MiB each and charged against a token bucket refilling at
`LATERE_TELEMETRY_PROXY_BYTES_PER_SEC`; over budget the relay answers `429` with
`Retry-After` and increments `latere.telemetry_proxy.rejected`.

Bytes rather than requests, because a backend bills by volume ingested: a
requests-per-second cap still admits maximum-size payloads at that rate. Watch
the counter before lowering the budget, and set `0` against a collector you are
not billed for.

The budget is per process, so the fleet-wide ceiling is the value times the
number of replicas mounting a relay. Size it against one replica's share, not
the total.

## Child spans

Use `ctx, end := otel.Start(ctx, "storage.read", attrs...)`, then call
`end(err)` once when the operation finishes (`nil` on success). Attributes
are `attribute.KeyValue` values from the OpenTelemetry API. The child inherits
the parent trace; errors add an exception event and error status. For a
consumer-specific instrumentation scope, use
`otel.StartScoped(ctx, "example.org/service/storage", "read", attrs...)`.
`otel.SetAttributes(ctx, attrs...)` adds fields learned after the span started.
The provider configured by `Bootstrap` or `Setup` owns export and sampling;
without a provider these calls are no-ops.
