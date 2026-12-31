# Changelog

Every tag has a section here, and the section is the body of the GitHub
release. A tag without one fails the release workflow, and `make release`
refuses to create it. Write under `Unreleased` as work lands; `make release
VERSION=vX.Y.Z` turns that into the tag's section.

The module is at `v0.x`: a minor bump may contain a breaking change, listed
under **Removed** or **Changed** with what to do about it.

## Unreleased

## v0.120.0 - 2026-12-31

### Fixed

- **`otel.Handler` keeps the query of a request out of its span with every
  version of otelhttp.** otelhttp v0.73.0 records it as `url.query`, so a token
  or a sign-in code in a query reached whoever reads the traces. `Handler` now
  gives otelhttp the request without its query. The handler, and the functions
  passed to `WithSkip`, `WithRouteTemplate` and `WithSurfaceAttr`, still get the
  whole request. A service that moves to otelhttp v0.73.0 needs this version.
- **`otel.Transport` keeps the query of an opaque URL out of `url.full`.** It
  did so only for a query in `URL.RawQuery`.
- **`net/http` removes the temporary files of an upload behind `otel.Handler`.**
  A handler that parsed a multipart form too large for memory left its files in
  the temporary folder, because `net/http` never saw the form. `Handler` now
  hands the form back to it. Files that are already there are named
  `multipart-*` and can be deleted while the service is stopped. In two cases
  files still stay, because `net/http` of Go 1.27.5 itself does not remove them:
  a request over HTTP/2, and a panic that nothing recovers. A handler that has
  to cover these calls `r.MultipartForm.RemoveAll()` itself, deferred.

### Changed

- **otelhttp v0.73.0**, which changes what HTTP telemetry looks like. Adjust
  the dashboards and alerts that read these:
  - The body size histograms `http.server.request.body.size`,
    `http.server.response.body.size` and `http.client.request.body.size` are
    off. Name the ones to keep, separated by commas, in
    `OTEL_GO_X_HTTP_METRICS_OPTIN`.
  - The metrics of a server have no `server.address` and no `server.port`,
    because a client chooses the `Host` header they came from. Its spans keep
    both.
  - The metrics of a client have no `url.scheme`, name the port also when it is
    the default one, and carry `error.type` for a status from 400 up.
  - A client span is named `GET`, where it was named `HTTP GET`.
  - The type `otelhttp.Transport` is gone. A test that looked for it can look
    for the `traceparent` header of a request.

## v0.119.0 - 2026-12-30

### Changed

- **OpenTelemetry v1.48.0**, whose OTLP exporters are repaired: a malformed
  exporter header could put a credential into the log, one bad entry could lose
  others of the same batch, and retries could block an export.

### Fixed

- **`otel` keeps exporting when a consumer moves to another version of the
  OpenTelemetry SDK.** The package named a schema version of its own. With an SDK
  that uses another one, such as v1.48.0, starting up logged "resource error;
  export disabled" and nothing was exported. It now takes the schema of the SDK
  that the program is built with. A consumer that moves to v1.48.0 needs this
  version.

## v0.118.0 - 2026-12-21

- Built with Go 1.27.5 and `golang.org/x/net` v0.64.0, which fix GO-2026-7037,
  GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, and GO-2026-7052.

### Added

- **`circuitbreaker.Breaker.Release`** gives the probe slot of a half-open
  circuit back when the probe ended without a result, such as a caller that
  went away. Call it wherever an admitted operation records neither success
  nor failure; without it the circuit stays shut for every later caller.
- **`bridge.Usage.Reported` and `bridge.Usage.OutputEstimate`.** Every usage
  the bridge returns, from `Response`, `Stream`, `StreamResponse`, `UsageOf`
  and a `UsageScanner`, now says whether the upstream reported any, and about
  how many tokens the output that was delivered holds. A meter can settle on
  the estimate when an answer came without usage or a stream broke off.
  `tokencount.Bytes` is the measure behind it.
- **`ratelimit.Buckets.Peek`** answers what `Allow` would without taking a
  token, for a caller that charges only some outcomes.
- **`s3.ListResult.Next`** answers the `StartAfter` of the next page, and
  nothing after the last. It holds for a listing with a delimiter, where a page
  can end in an object or in a prefix.

### Changed

- **`bridge.Usage.Output` counts Gemini's thinking tokens**, which Google
  reports beside the candidates, so Output means the same for every wire.
  Input counts the tokens Gemini's own tools added to the prompt.
- A translated answer whose usage is all zeros counts as one that reported
  none.
- **`oidc.ErrSwitchOrgRefused` means only that the person is not a member of the
  organization.** `SwitchOrg` answered it for every failure, an issuer that was
  down included. A refresh token the issuer no longer takes now wraps
  `ErrSessionExpired`, and any other failure wraps neither, so a caller can
  say that the switch can be tried again.
- **A translated request asks for the reasoning its caller asked for.** Toward
  Anthropic, `none` sends no thinking and the lowest effort, `max` passes
  through, and a value the API does not have leaves the effort to the model
  and is reported as a loss; all three were sent as `high`. Toward OpenAI,
  adaptive thinking without an effort sends no effort, where it sent `low`.
- **A translated stream that ends early is an error.** The Anthropic decoder
  answers `io.ErrUnexpectedEOF` without a `message_stop`, and the Chat
  Completions decoder without a finish reason or `[DONE]`, as the Responses
  and Lux decoders do. A runtime that closes without `[DONE]` is still read,
  as long as it sent a finish reason.
- **`authz/server` reads the bearer as `bearer.FromRequest` does**: the scheme
  has no case, and space around the token is dropped.

### Removed

- **Packages that nothing imports:** `dag`, `dircp`, `drive`, `gitutil`,
  `ndjson`, `pagination`, `routine`, `syncmap`, `trackedwg`, `tree`,
  `watcher` and `wait/waittest`. A module that uses one stays on v0.117.0 or
  copies it.
- **Parts of other packages that nothing uses:**
  `circuitbreaker.BackoffBreaker` with `NewBackoff` and `BackoffConfig`;
  `cmdexec.Tx`, `NewTx`, `TxError` and `StepError`; `envutil.Int`, `IntMin`
  and `Duration`; `pubsub.WithClone` and the hub's `SubscribeWake`,
  `UnsubscribeWake` and `SubscriberCount`; `oidc.LoadConfigWithPrefix` and
  `oidc.Client.GetSessionByName`, which served a move of variable and cookie
  names; and `bridge.CountTokens`, for which `CountTokensFor` with the body's
  dialect stands in.
- **`health.Options.LegacyHealthz`**, the `/healthz` alias for the one release
  in which a manifest moves. Point probes at `/livez` and `/readyz`.

### Fixed

- **The egress gateway reads a principal's secrets for every request**, not
  once for a tunnel, so a secret that is deleted or replaced while a workload
  keeps a connection open is not sent again.
- **The egress gateway reads the next request on an HTTP/1.1 connection only
  after the whole body before it**, or closes the connection.
- **The egress gateway bounds a request's headers on HTTP/1.1** at 1 MiB, as it
  does on HTTP/2, and answers 431 above that.
- **A response the upstream breaks off reaches an HTTP/2 workload as broken
  off** and not as a complete, shorter one. HTTP/1.1 already did this.
- **A refreshed session holds the roles its new token names**, an empty list
  included.
- **The usage of a Responses API answer is read**, whole and streamed. The
  bridge knew only the member names of Chat Completions, so `UsageOf` and
  `UsageScanner` reported none.
- **`bridge.SetModel` and `SetModelInFrame` write the model into the frames of
  a Responses API stream**, where it sits inside `response`.
- **An issuer that is down or slow no longer holds up token checks.** Once the
  key set of `authkit/jwt` is past its TTL, one check waits for the refresh and
  the others use the keys at hand; a refresh that failed is tried again after
  five seconds. They used to queue for one timeout each.
- **A token signed with a new key is accepted while the key set is being
  fetched.** The check waits for the fetch that is running instead of answering
  with an unknown key.
- **`oidc.ServiceTokenSource` bounds each caller's wait by its own context.**
  Callers share one token request instead of queueing behind it, a request
  that fails leaves the held token in use until it expires, and a cancelled
  caller no longer fails the others.
- **The requests `authkit/oidc` makes to an issuer end after 10 seconds** when
  the caller's context has no deadline and it was not given an HTTP client.
- **A translated stream goes on past an Anthropic server tool.** Its call and
  result, for which the other dialects have no member, are left out whole, as
  they are in an answer that is not streamed. Their deltas used to end the
  stream.
- **`bridge.Stream` reports an event the caller's dialect cannot carry as
  `StreamFailed`**, with the error frame, and keeps `WriteFailed` for a write
  to the caller that failed.
- **A streamed answer with redacted thinking reaches a Messages and a Responses
  API caller.** The Messages stream carries the block, the Responses stream
  leaves it out, as both do in an answer that is not streamed.
- **A model's refusal reaches the caller of another dialect.** Its words are
  delivered as text and the stop reason is `refusal`, from a Chat Completions
  stream and from the Responses API whole and streamed, where a filtered
  answer counts as one too. The answer used to look empty and complete.
- **The local sandbox's proxy passes a plain HTTP answer on as it comes.** An
  event stream reaches the stage event by event, and an answer the
  destination broke off is an error to the client instead of a short body.
- **A local stage is still found after the machine changes time zone.** Its
  start time is read in UTC, so a running stage stays the driver's to observe
  and stop. A stage that an earlier release started is not found by this one,
  so stop the local stages before the update.
- **`httpjson.Write` keeps the status of an answer with bytes that are not
  UTF-8.** The replacement character takes their place. Such an answer was a
  plain-text 500.
- **Usage in the Responses API's shape counts cache writes** in
  `input_tokens` and `total_tokens`, and names them in
  `input_tokens_details.cache_write_tokens`, as the Chat Completions shape
  does.
- **An insert into a full `cache.TTLCache` costs the same at any size.** It
  looks at a few entries for an expired one before it evicts the least
  recently used, where it went through the whole map.

## v0.117.0 - 2026-11-16

### Changed

- **A state may be any identifier the column stores.** `statemachine.New`
  accepts upper and lower case, so a table can use the stored type directly
  instead of a second lower-case type. Two states that differ only in case
  are refused, and `New` names the pair.

## v0.116.0 - 2026-11-16

- Built with Go 1.27.4, which fixes GO-2026-6859.

### Changed

- **`statemachine` is a validated table with start states.** `New(name,
  initial, next)` replaces `New(map)` and returns an error: every state is
  a key of `next` (a terminal state maps to nothing), every state is
  reached from an initial state, and no state lists itself or a successor
  twice. The table is copied and immutable, and every list it returns is a
  sorted copy. `Validate(from, to)` is now `Check(from, to)`, and its error
  wraps `ErrIllegalTransition`, renamed from `ErrInvalidTransition`.
  `Allowed` is now `Next`. To move: declare terminal states as keys with
  `nil`, pass the start states, wrap the call in `Must` for a package
  variable, and rename the calls.

### Added

- **`statemachine.Table.Sources`, `Terminal`, `CheckStart` and `Graph`.**
  `Sources(to)` is the condition of a guarded write,
  `UPDATE ... WHERE status = ANY($sources)`.
- **`statemachine/statemachinetest`.** `Exhaustive` and `Race` drive a
  service's own writers, against its own store, through every pair of
  states and every pair of racing successors. `Models` renders each table
  into a Lean 4 model with proofs and a TLA+ model of concurrent writers,
  and fails a test when the committed models differ from the tables. The
  `lean` and `tla` gates of lateregate check the rendered models. How the
  code and the models stay in step is in `statemachine/README.md`.

## v0.115.0 - 2026-11-07

### Security

- **`otel.Transport` keeps no query on a client span.** `url.full` held
  the whole URL, so a token, a cursor or a name in a query reached the
  telemetry backend. It now holds the scheme, host and path, and drops
  the query, the fragment and any user info. Server spans from
  `otel.Handler` already recorded the path alone; a test now holds them
  to it.

## v0.114.0 - 2026-11-06

### Added

- **`authz.Options.DefaultTTL` sets how long a client caches an allow whose
  answer names no `ttl`.** A service whose operator configures that
  default passes it here, and the `Decision` reports it as the allow's
  `TTL`. Zero keeps `authz.DefaultTTL`, sixty seconds, and a value past
  `authz.MaxTTL` is held at the cap an answer's own `ttl` meets.
  `authz.ParseDecision` is unchanged.

## v0.113.0 - 2026-11-05

### Changed

- **`httpjson.WriteError` writes the members of `details` in sorted
  order**, as it did before v0.112.0. Two errors with the same details are
  the same bytes again, so a service can answer a refused request exactly
  as it answers a missing object. Other `httpjson.Write` bodies keep their
  v0.112.0 behavior.

## v0.112.0 - 2026-11-05

### Changed

- **Every package encodes and decodes JSON with `encoding/json/v2`.**
  Exported `json.RawMessage` fields and parameters are now
  `jsontext.Value`, the same type under another name, so callers keep
  compiling. Struct tags moved from `omitempty` to `omitzero` where the two
  differ under v2, so every field that was omitted before still is, in
  every package.
- **`httpjson` responses write a nil list or map as `[]` or `{}`**, leave
  map keys unsorted and no longer escape `<`, `>` and `&`. The `health`
  document and the `authz/stub` and `authkit/issuertest` servers end their
  bodies without a newline. Error text from a malformed request body
  changes.
- **Model-provider requests keep their bytes.** `llmdialect` and
  `llmdirect` write provider payloads with sorted keys and nil lists as
  `null`, as before, and read provider answers leniently: a repeated name,
  invalid UTF-8 or a name in another case is accepted.
- **`authkit/jwt` refuses a token whose header or claims repeat a name,
  hold invalid UTF-8 or spell a claim in another case** (`ErrMalformedToken`),
  where it took the last value or matched the case before. RFC 7519 makes
  claim names case-sensitive and lets a parser reject duplicates.
- Requires `latere.ai/x/sdk-go` v0.33.0, whose wire types carry the same
  tags, so Lux requests omit unset flags as before.

## v0.111.0 - 2026-11-05

### Added

- **`pgxmigrate` reports a dirty schema and a newer one as typed errors.**
  `Up` and the new `To` wrap `ErrDirty` and `ErrNewer`, read under
  migrate's own lock. A caller that read the version itself before `Up`
  saw another replica's migration in progress as a failed one and
  exited; it can now drop that read and branch on the error. `HighestOf`
  reads the highest version a migration directory carries, and
  `DriverURL` turns a Postgres URL into the one migrate's pgx driver
  reads, dropping the `pool_` settings the server would refuse.
- **`authz.Filter.Admits` is the row test for a list decision.** The
  `Filter` type now states the contract: no filter does not narrow, an
  empty owner list does not narrow by owner, and a filter that names
  labels admits only rows carrying them, so a row with no labels never
  passes it. `RestrictByClaims` reads a request's grants and narrows a
  decision by them in one call, and `Vocabulary.Check` validates a
  request against the action table.
- **`retryafter`** reads `Retry-After` as seconds, whole or fractional,
  or an HTTP date, and saturates at the longest duration where a hand
  parse overflowed into a negative wait. `Format` writes a wait in whole
  seconds rounded up.
- **`ulid`** mints prefixed, time-ordered identifiers in either case,
  increasing within a millisecond and safe for concurrent use, validates
  them in either case, and reads their timestamp back.
- **`clientip`** finds the caller's address behind reverse proxies: the
  rightmost forwarded entry that is not a trusted proxy, with IPv4-mapped
  addresses unmapped so one client has one address.
- **`requestid`** reads, checks and mints `X-Request-Id`: 1 to 128 bytes
  of visible ASCII, so a value is safe to log and echo back.
- **`sanitize.OneLine` and `sanitize.IsLine`.** `OneLine` collapses every
  run of whitespace, carriage returns, tabs and line separators included,
  to one space and cuts at a rune budget without splitting a character.
  `IsLine` refuses control characters, line and paragraph separators,
  and bidirectional controls.

### Changed

- **`authz.Client.Authorize` refuses a request whose resource is of
  another kind than its action acts on**, with `*KindMismatch`, before
  anything is sent, when the client has a vocabulary. An endpoint built
  on `authz/server` already answered such a request 400. A core that
  sends a list or a create with an empty resource kind gets the error
  too: set the kind.
- **`authz.Request` sends nil claims as `{}`**, not `null`, so a nil map
  and an empty one are the same request on the wire and in the cache.
  A struct that embeds `Request` now marshals as the request alone; hold
  it in a named field.
- **`pgxmigrate.Up` waits up to `LockTimeout`, five minutes, for the
  migration lock** where it gave up after 15 seconds, so a replica that
  starts during another's migration waits instead of failing.
- **`vendors/typesafe` and `vendors/linkup` read `Retry-After` through
  `retryafter`.** linkup now reads a fractional count of seconds;
  typesafe no longer reads an exponent such as `1e3` or infinity as a
  wait.

## v0.110.2 - 2026-10-29

### Fixed

- **A streamed answer reaches an HTTP/1.1 workload with its end marked.**
  A response of no known length, such as the event stream a model sends
  over HTTP/2, was written to be read until the connection closed, while
  the gateway kept the connection open for the next request, so the
  workload waited forever. It is now sent chunked, and the connection
  serves the next request.

## v0.110.1 - 2026-10-29

### Fixed

- **A terminated HTTP/1.1 request reads an HTTP/1.1 response.** When the
  gateway reached an upstream over HTTP/2, it wrote the upstream's status
  line, `HTTP/2.0 200 OK`, back to a workload that spoke HTTP/1.1. curl
  read it; Bun, and so Claude Code, refused the response as a connection
  error. The response is now written as HTTP/1.1.

## v0.110.0 - 2026-10-29

### Added

- **`egress.PublicDialer` keeps a gateway's workloads off its operator's
  network.** It connects only to public addresses, and to the non-public
  ranges the operator passes in. It checks the address each connection
  dials, after the name was resolved, so a name that resolves to a private,
  loopback or link-local address is refused like the address itself, and so
  is a name whose next lookup answers differently. A refusal wraps
  `egress.ErrNonPublicDestination`. `egress.CheckPublic` applies the same
  rule to one address, for a caller handed an address rather than a name.
  Public has the same meaning as for a `hostsandbox` deny-list stage, which
  now shares the rule.
- **`egress.Gateway.Dial` is the one place the gateway opens an upstream
  connection**, for a passthrough tunnel and a terminated request alike. Set
  it to `PublicDialer` to apply that check to both; nil dials directly, as
  before.
- **`egress.Gateway.Refused` reports a terminated request the dialer
  refused.** It is called once per request, with the workload's principal
  and the request as rebuilt toward the upstream, so an embedder can record
  each refusal on a tunnel that carries many requests. The workload is
  answered `403 Forbidden` over HTTP/1.1 and HTTP/2 alike, not `502`.

## v0.109.0 - 2026-10-22

### Added

- **`hostsandbox` has an opt-in deny-list network under Seatbelt.** A stage
  whose `Network.Mode` is `NetworkDenylist` may reach any host except those
  `Network.Blocked` names, through the same egress proxy as an allowlist and
  on the same port rules: any host on 443 for a CONNECT and 80 for a plain
  request, and a host `Domains` names as `host:port` on that port. A blocked
  entry matches as an allowlist entry does (`*.example.com` does not cover
  `example.com`, so block both), a host alone on every port and `host:port`
  on that port. A name whose last label is a number (`2130706433`,
  `0x7f.0.0.1`) is refused, since a resolver reads it as an address. An
  address entry blocks every spelling of that address, its form under the
  well-known NAT64 prefix (`64:ff9b::/96`) among them, and also any name
  that resolves to it; a network's own NAT64 prefix is not recognized.
  Otherwise the deny list is about names: the proxy refuses this machine,
  its Wi-Fi and Ethernet networks (for IPv6 the /48 around each of its
  addresses there), its own addresses, private, carrier-grade NAT,
  link-local (the cloud metadata endpoint among them), unique local,
  multicast, reserved, benchmarking and documentation addresses, and every
  IPv6 address outside global unicast, by the address each connection dials,
  so rebinding a name reaches none of them. The benchmarking range,
  198.18.0.0/15, is where a proxy or VPN app's fake-IP mode answers every
  name from, so on a Mac running one a deny-list stage reaches nothing until
  that mode is off. Every failure to reach a host gets the same answer, so a
  stage learns neither what a name resolved to nor whether a local name
  exists. It is never a default. With it, everything a stage can read could
  be sent to any server, so tell the person that before turning it on.
  `Capabilities` declares it only under Seatbelt in a program that calls
  `Main`; under srt, `Launch` and `Command` refuse it with
  `ErrUnenforceableNetwork`, as they do a `Blocked` list on a stage of
  another mode and a deny-list entry they cannot read. An allowlist decides
  exactly as before.
- **`StageSpec.OnRefused` tells the launching program when a stage's network
  refuses a host.** It is called with the host and port alone, never the
  request line, headers, path or body, once per host and port a minute and
  for at most 256 a minute, for a stage under Seatbelt whose network goes
  through the egress proxy. With `OnRefused` set, an empty allowlist runs
  the proxy too, in a program that calls `Main`, so the first host a stage
  asks for is reported. The host is the one the stage asked for, an ASCII
  name or an address in the canonical form of the address it reaches; any
  other host is refused unreported. So are a localhost name, an address the
  network refuses whatever an Allow says, and an address spelled another
  way, though an allowlist entry of that exact spelling would admit it. A
  slow reader loses refusals instead of holding up the stage's network, and
  the line in the stage's output stays. A detached stage reports for as long
  as the process that launched it runs. A running stage's network does not
  change: to let the person allow a refused host, widen your own record of
  the session's network and start the next stage with it. `Command` passes
  the refusals in the command's `ExtraFiles`; leave them as they are, and
  call the cleanup, which now waits up to two seconds for the refusals still
  on their way.

### Changed

- **Seatbelt needs `hostsandbox.Main` for every stage.** A stage with no
  network now starts from its launcher too, so under an explicit
  `IsolationSeatbelt` in a program whose `main` does not call `Main`,
  `Preflight`, `Launch` and `Command` refuse with a `NotReadyError` of
  `ConditionNoLauncher`, and `Capabilities` declares no network mode.
  Before, such a program could still run stages with no network. Call
  `hostsandbox.Main()` as the first statement of `main`, or compose the
  driver with `Isolation: IsolationSRT`. `IsolationAuto` is unaffected: it
  picks Seatbelt only in a program that calls `Main`.

### Fixed

- **A stage under Seatbelt holds its stdin, stdout and stderr and no other
  descriptor of the program calling the driver.** Before, a descriptor that
  program held open without close-on-exec, one it was started with or made
  through `syscall.Pipe`, `Dup2`, cgo or a C library, passed to the stage.
  There an inherited file stayed writable and an inherited socket stayed
  connected whatever the stage's profile said, since Seatbelt checks a file
  when it is opened and a socket when it connects, so a stage with no
  network could reach the network through a leaked socket. Every stage now
  starts from its launcher, which closes every descriptor above stderr when
  the stage starts; a stage with no network has no proxy, and its launcher
  becomes `sandbox-exec` in the same process, so its pid, exit status and
  process group are as before. The launcher, which runs outside the sandbox,
  also starts without the dynamic loader's variables (`DYLD_*`) of a stage's
  environment, which would load a library a stage left in its workspace into
  it; the stage never received them through `sandbox-exec`, so nothing a
  stage sees changes. Under srt, what a stage inherits is still srt's to
  decide.
- **`hostsandbox` pins a bare repository's folder inside a writable grant
  under Seatbelt.** A bare repository is a folder whose name ends in `.git`,
  holding its config and hooks at the top level. Those were already denied, so
  a stage could not edit them in place, but the folder itself could be removed,
  renamed or created, which let a stage replace a whole bare repository while a
  session ran. Inside a writable grant, at any depth, a name ending in `.git`
  now cannot be removed, renamed away or created, so a repository the
  operator later pushes to by its `.git` path cannot be swapped for one
  carrying hooks of the stage's choosing. Moving the ordinary folder that holds
  one still works and carries it along, still protected, and nothing named
  `*.git` can be created at the path it left. A bare repository moved into a
  gitdir's `refs`, `logs` or `objects`, where everyday git writes freely, keeps
  its config, hooks, server-info exclude and attributes, and the files that
  point git at another repository denied, so it cannot be edited there and moved
  back. The rule that makes this hold: a stage can create no directory (or
  symbolic link) whose name ends in `.git` anywhere in a grant, so there is no
  bare repository it can build and then move to a path the operator pushes to,
  whether by renaming the folder or by moving an ordinary ancestor that carries
  it. A branch or tag whose last name ends in `.git` is unaffected: git stores
  it as a file, and a file of that name may still be created and removed under
  refs or logs.
  The cost: a stage can no longer create a file or folder whose name ends in
  `.git` outside git's refs and logs, nor any `.git`-named directory at all.
  `git init --bare`, `git clone --bare`, `git clone --mirror` and `git bundle
  create` under such a name fail, as `git init` and `git clone` already do; a
  branch or tag whose name has a `.git` component mid-path, such as
  `foo.git/bar`, cannot be created, since it needs a `.git`-named directory
  (one whose whole name is the last component, such as `foo.git`, still works);
  and a checkout of a branch that tracks a `.git`-named path cannot write it:
  git reports the error but may still exit 0, leaving the path missing from the
  working tree. A non-bare repository's `.git`, denied whole already, is
  unaffected; a grant whose own name ends in `.git` is pinned only when it lies
  inside another writable grant. A local remote named without its `.git`
  suffix may reach a folder of that shorter name, which is not protected, so
  name a local remote in a grant by its full `.git` path. Everyday git,
  including a push or a fetch into a bare repository that already exists,
  still works.
- **`hostsandbox` lets `git gc` finish in a granted repository under
  Seatbelt.** Packing the refs writes `packed-refs.new`, and refreshing the
  server-info ref advertisement writes `info/refs` through a temporary of its
  own, in the `info` directory git makes when a repository has none; all of
  these were denied, so gc reported errors (it still exited 0, so the failure
  was easy to miss). They are now allowed, as data git writes; the pack
  advertisement git also refreshes, `objects/info/packs`, was allowed already.
  `info/exclude` and `info/attributes`, which name ignore patterns and filter
  commands, stay denied, inside a moved bare repository too.
- **`hostsandbox` refuses a writable grant of the file system root under
  Seatbelt.** The per-grant protections are regular expressions anchored on
  the grant, and at the root the anchor matched no path, so a writable grant
  of `/` would have silently dropped every one of them, besides handing a
  stage the whole machine. `RenderSeatbelt` now returns an error naming it. A
  read-only grant of the root is unaffected.

## v0.108.0 - 2026-10-21

### Fixed

- **`hostsandbox` denies cloning a directory under Seatbelt.** A directory
  clone copies every file below it, the ones a stage may not read among them,
  into the clone, which the stage may read. Cloning a directory is now denied
  everywhere, so a read denial holds against it. Cloning a single file and an
  ordinary recursive copy, which falls back to copying when a clone is
  refused, still work.
- **`hostsandbox` keeps a write denial on the path it names even when the
  path does not yet exist.** When a denied path lies inside a writable folder
  and a directory on the way to it does not exist at render time, that
  directory now cannot be created: not as a symbolic link, not by renaming a
  prepared directory into its place, not directly. So a stage cannot plant
  the denied file under a name it controls. A denial whose path already runs
  through a symbolic link that leads nowhere is refused, with an error naming
  the link. Creating ordinary files and directories elsewhere in the folder
  is unchanged. If you grant a home folder writable while `~/.docker` or
  `~/.config` does not exist, the always-denied `~/.docker/config.json` and
  `~/.config/gcloud` keep a stage from creating those folders, so a tool
  that keeps its settings under `~/.config` fails there: create both folders
  before granting the home folder.

## v0.107.0 - 2026-10-21

### Fixed

- **Built with Go 1.27.3,** which fixes GO-2026-6809, a flaw in the
  standard library's certificate verification that this code can reach.
- **`hostsandbox` runs a stage whose writable folder has a long path under
  Seatbelt.** macOS's sandbox-exec reads at most 1023 bytes in one string of
  a profile and refuses the whole profile over that, so every command exited
  65 with "Error reading string" and none ran. A writable folder's
  protection patterns repeat its path, so any writable folder whose path is
  255 bytes or more reached it, with each character a regular expression
  gives meaning (`. ( ) [ ] { } ^ $ | ? * + \`) counting twice and each
  Chinese or Japanese character three times.
  `RenderSeatbelt` now writes a longer value as `(string-append ...)` of
  pieces that each fit, which reads as the same value; a profile with no
  such value renders exactly as before. A path itself longer than 1023
  bytes, the longest macOS opens, is still refused, now by `RenderSeatbelt`
  with an error naming it: its symbolic links cannot be resolved, so a
  denial of it would not hold.
- **`hostsandbox` keeps a denial inside a writable folder on the path it
  names under Seatbelt.** When a path denied for reading or for writing lies
  inside a writable folder, the writable folder and every directory between
  it and the denied path now stay in place: a stage may not rename, swap or
  remove them. Files inside them are still created, written and removed as
  before. A profile with no denial inside a writable folder renders exactly
  as before.
- **`hostsandbox` refuses a path it cannot resolve under Seatbelt.** A path
  in a profile whose symbolic links cannot be resolved, through a loop of
  links, a directory that may not be searched or any other failure, makes
  `RenderSeatbelt` return an error naming it, since a rule written without
  the resolved path would not cover the path a stage reaches. A path that
  does not exist yet, including one below a file, is resolved through its
  deepest existing folder as before.

## v0.106.0 - 2026-10-20

### Added

- **`otel` exports the Go runtime's metrics.** When export is on,
  `Bootstrap` and `Setup` start the OpenTelemetry runtime instrumentation on
  the exporting meter provider: memory in use, allocated and its GC goal,
  goroutines, GOMAXPROCS, GOGC and the scheduling latency histogram, as
  `go.memory.*`, `go.goroutine.count`, `go.processor.limit`,
  `go.config.gogc` and `go.schedule.duration`. A service gets them by taking
  this release; nothing in its code changes. Without an endpoint, or with
  `OTEL_SDK_DISABLED=true`, they are not started.

## v0.105.0 - 2026-10-20

### Changed

- **The Go SDK is at v0.1.0, which renames two fields of the lux dialect's
  types.** `lux.Reasoning`'s `Effort` is `Level`, and `lux.Usage`'s
  `CostUSDMicro` is `CostMicroUSD`, since both are the SDK's
  `llm/wire` types under another name. `ir.Effort` is now an alias of the
  SDK's `wire.ReasoningLevel`; its name and constants in `ir` are unchanged,
  so code that names them through `ir` compiles as before. The JSON on the
  wire is unchanged, held to the same golden.

## v0.104.0 - 2026-10-20

### Added

- **`llmdirect` calls a provider directly in the Lux dialect,** with
  the caller's own key and the translation done on the caller's machine
  through the same backends the Lux gateway uses: Anthropic, OpenAI (its
  reasoning models through the Responses API), Gemini, OpenRouter, Ollama,
  Moonshot, xAI and Zhipu. `Generate` and `Stream` take and return the Go
  SDK's `llm` types, with the signatures of `llm.Client`'s, so an interface a
  program declares takes either client. Fields the provider cannot represent
  are named in `Result.Loss` and `Stream.Loss`. Each call is traced through
  `otel`, as in `luxsdk`. It sits beside `llmdialect`, not in it, since it
  owns the transport and credential that `llmdialect` leaves to its consumer.

### Changed

- **The lux dialect's wire types are the Go SDK's.** `llmdialect/lux`'s
  `Request`, `Response`, `Message`, `Block`, `Event` and the rest, and the
  IR's closed vocabularies (`ir.Role`, `ir.BlockType`, `ir.ToolChoiceMode`,
  `ir.Effort`, `ir.LogProb`, `ir.StopReason`, `ir.EventType`, `ir.Dialect`),
  are aliases of the types in `latere.ai/x/sdk-go/llm/wire`, which the SDK's
  `llm` client names too, so the public client and the gateway's codec read
  and write one definition. The bytes on the wire are unchanged, held to a
  golden written by the codec before the move. Code that names the types
  through `lux` or `ir` compiles unchanged. `llmdialect` now reaches that one
  package, which imports the standard library alone and sends nothing; a
  footprint gate that lists what `llmdialect` may reach admits
  `latere.ai/x/sdk-go/llm/wire`.

### Removed

- **`luxsdk`.** Calls to Latere's models through the platform are the Go SDK's
  `latere.ai/x/sdk-go/llm`: `llm.New(cfg)` with a `latere.Config` in place of
  `luxsdk.New(baseURL, luxsdk.WithAPIKey(key))`, the key read from
  `LATERE_KEY` in place of `LUX_API_KEY`, `llm.WithLabels` in place of
  `WithCostTags`, and `Stream.Events()`, a range-over-func iterator, in place
  of `Stream.Next`. Calls straight to a provider are `llmdirect`:
  `llmdirect.New` in place of `luxsdk.NewDirect`, with the same providers and
  options. `luxsdk.Caller` has no replacement; declare the interface where it
  is used.

## v0.103.0 - 2026-10-19

### Added

- **`hostsandbox` runs stages under macOS's own Seatbelt,** with nothing
  installed: no srt, no Node.js, no ripgrep. `Config.Isolation` chooses
  `IsolationSeatbelt` or `IsolationSRT`. `IsolationAuto`, the zero value,
  picks Seatbelt on macOS in a program whose `main` calls `hostsandbox.Main`,
  and srt otherwise, so a program that has not adopted it keeps srt. Handles,
  status files, `Observe`, `Output`, `Stop`, `Discard` and `Command` behave
  the same under both, so a stage launched under one is managed by a driver
  composed with the other.
- The Seatbelt profile (`RenderSeatbelt`) follows srt's path policy, with a
  grant never widened through a symbolic link that leads out of it and a
  writable grant that is a link refused. Inside a writable grant, at any
  depth, a stage can neither write nor move, create or replace what a shell,
  direnv, git, an editor or an agent acts on later: shell startup files,
  `.envrc`, `.gitconfig`, `.gitmodules`, `.mcp.json`, `.ripgreprc`, any
  `*.code-workspace`, the whole of `.vscode`, `.idea`, `.claude` and
  `.cursor`, and every `.git` in git's layout. A gitdir allows back only what
  everyday git writes (objects, refs, logs, the index and its split-index
  companion, the merge and rebase state, and the like), so a control file the
  allowance does not name (config, hooks, commondir, gitdir, info, an objects
  alternates file, or a name git adds later) stays denied by default, and a
  protected name nested below a writable subdir (a `.git` or an agent's or
  editor's settings hidden in `refs`, `logs` or `objects`) is denied too: a
  stage cannot point git at a hook, object store or common directory of its
  own. A submodule's gitdir at any depth under `.git/modules` (git stores a
  submodule `a/b` at `.git/modules/a/b`) is covered the same way. A bare
  repository, a directory whose name ends in `.git`, is protected the same
  way: its config and hooks are denied and a push into it still works.
  Everyday git works (add, commit, branch, checkout, merge, rebase,
  cherry-pick, stash, tag, bisect, gc, fetch and work in a submodule); `git
  init`, `git clone`, `git config`, `git remote`,
  `git submodule` and `git worktree add` inside a grant fail, as under srt's
  default. A stage reaches no preferences service; it reads preferences only
  from files it is granted.
- Under Seatbelt, a network allowlist is enforced by an egress proxy beside
  the stage. A host named alone is admitted for a CONNECT to port 443 and a
  plain request to port 80, a host named as `host:port` on that port alone.
  The proxy does not terminate TLS, and refuses this machine and its
  link-local network. A refusal is noted in the stage's output.
- `hostsandbox.Main`, called as the first statement of `main`, lets the
  driver start the program again as an allowlisted stage's launcher, which
  serves its proxy for as long as the stage runs.

### Changed

- **A required program's directory is never granted when it is the root or
  holds the home directory,** under srt as under Seatbelt, so a program
  reached through a planted link cannot open the home directory.

## v0.102.0 - 2026-10-18

### Added

- `hostsandbox.Driver.Command` runs a stage attached: the srt command for a
  `StageSpec`, rendered with the same profile, deny table and network as
  `Launch`, returned as an `*exec.Cmd` whose stdin, stdout and stderr the
  caller sets, with a cleanup that removes its settings file. Use it for a
  stage that reads input from its caller. The stage is not detached: its
  pipes close when the calling process exits, and its context ending kills
  its whole process group. It records no status and returns no handle; the
  exit code is the command's.
- `hostsandboxtest.Attacher` names a driver with that attached form, and
  `hostsandboxtest.Run` holds one to it: stdin reaches the stage, the exit
  code returns, and the context ending ends it. A `Subject` whose driver is
  an `Attacher` sets the new `Copy` field, an argv that copies stdin to
  stdout. Drivers that are not attachers skip those cases and need no
  change.

## v0.101.0 - 2026-10-18

### Fixed

- `llmdialect/openaichat`, `llmdialect/openairesp`: an image a tool
  returns, such as a PNG a read tool opens, reaches the model. Both
  encoders dropped it and reported `tool_result.image` lost, so a model
  on either dialect never saw a picture it opened with a tool. On Chat
  Completions, whose tool messages carry text only, the tool message
  keeps the result's text and the user message after the turn's tool
  messages opens with the images, each result's under a text part naming
  its tool call; a result with no text gets a one-line pointer to them.
  On Responses the `function_call_output` carries them itself, as the
  list form of `output` with `input_text` and `input_image` parts; a
  text-only result keeps the string form. `tool_result.image` is no
  longer reported by any codec.
- `llmdialect/openairesp`: the frontend reads a `function_call_output`
  whose `output` is a part list, the form a caller uses for a tool that
  returns an image. Such a request was refused as malformed; its text and
  image parts now become the tool result's blocks, and a file part is
  reported lost as `content.input_file`.

## v0.100.0 - 2026-10-18

### Added

- `pricelist`: reads a model list in OpenRouter's format, such as
  OpenRouter's public one at `pricelist.DefaultURL`, into typed models.
  Each price is read exactly, as micro-USD per million tokens rounded
  half-even (`Price.PerMillion`), and three answers stay apart that a
  plain number would merge: a price written as exactly zero
  (`Price.Zero`), a price that is no fixed one, such as OpenRouter's `-1`
  or a malformed or sub-micro-unit value, and a price the row does not
  state (`Price.Stated`). A model carries its prompt, completion,
  cache-read and both cache-write prices, the long-context tiers that
  replace them from a prompt length on, and its name, listing time,
  context window, output limit, input and output modalities and supported
  parameters. `Fetch` reads the list over HTTP, with `WithUserAgent` to
  name the reader; `Decode` reads one from any reader. A list with no
  model is an error, so an outage that answers an empty list is never
  read as a list with no prices.

## v0.99.0 - 2026-10-17

### Fixed

- `llmdialect/openaichat`: a request for a model named under the `qwen`
  vendor, such as `qwen/qwen3.6-plus` on OpenRouter, carries its cache
  breakpoints as `cache_control`, as an Anthropic model's has since
  v0.98.0. Alibaba, which serves Qwen models, caches only what is
  marked, so an agent loop on one paid full input price every turn; with
  the marks a turn reads the conversation from the cache. Every other
  vendor's providers cache a repeated prefix on their own and get no
  marks: OpenAI's own endpoint refuses an unknown member, and on a
  Google model a mark makes OpenRouter write a new cache on every turn
  of an agent loop instead of reading Gemini's implicit one.

## v0.98.0 - 2026-10-17

### Fixed

- `llmdialect/openaichat`: a request for a model named under the
  `anthropic` vendor, such as `anthropic/claude-sonnet-4.5` on OpenRouter,
  carries its cache breakpoints as `cache_control` on the system part, the
  user part, or the tool message they follow, so the provider's prompt
  cache serves the repeated prefix of an agent loop. Before, every
  breakpoint was dropped and each turn paid full input price. Other
  models are encoded as before.
- `llmdialect/openaichat`, `llmdialect/bridge`: OpenRouter's
  `prompt_tokens_details.cache_write_tokens` is read as cache writes and
  no longer counted as fresh input. A translated answer on Chat
  Completions counts cache writes in `prompt_tokens` and reports them as
  `cache_write_tokens`.
- `llmdialect/openaichat`: a `cache_control` on a content part of a Chat
  Completions request is kept as a cache hint, so a translation to the
  Messages API keeps the breakpoint.
- `llmdialect/anthropic`: a cache hint on a tool result is written as its
  `cache_control`; it was dropped, which lost the breakpoint an agent loop
  places after its latest tool result.

## v0.97.0 - 2026-10-17

### Changed

- `email`: `Sender.Send` takes one `Message` instead of a recipient,
  subject and HTML body. Replace `Send(ctx, to, subject, html)` with
  `Send(ctx, email.Message{To: to, Subject: subject, HTML: html})`, and
  give a test double the same signature.

### Added

- `email`: `Message.Text` sends a plain-text body beside the HTML, for
  clients that do not show HTML. Over SMTP the body becomes
  `multipart/alternative`, each part quoted-printable.
- `email`: `Message.ReplyTo` sets where a reply goes, such as a monitored
  mailbox behind a no-reply sender. A value that is not one address, or
  that carries a line break, is refused before anything is sent.
- `email`: `Layout` renders a message into one HTML frame that works
  across mail clients: a logo, with a variant for dark mode, above the
  message, and a reason line, copyright and links below it. A message is
  a `Content` of typed blocks (`Paragraph`, `Note`, `Code`, `Button`,
  `Facts`) built from `Text`, `Strong` and `Link`; `Render` escapes every
  value and returns the HTML and the plain-text body together.

## v0.96.0 - 2026-10-17

### Added

- `email`: `WithFrom` sets the From header the Mailgun transport sends,
  a bare address or one with a display name. Without it the transport
  still sends from `noreply@` its sending domain. The address may sit on a
  parent of the sending domain (`noreply@example.com` through
  `mg.example.com`), which passes DMARC under relaxed alignment. `New`
  refuses an address that does not parse. The transport also sets the
  Sender header to the From address, so Outlook does not show the message
  as sent on behalf of an address on the sending domain.

## v0.95.0 - 2026-10-11

### Fixed

- `luxsdk`: `Result.Loss`, `Stream.Loss()` and `TokenCount.Estimated` now
  carry what the gateway reports. The client read `X-Lux-Compat-Loss` and
  `X-Lux-Compat-Estimated`, which the gateway does not send, so the loss
  report was always empty and every token count looked exact. It reads
  `Lux-Loss` and `Lux-Estimated` now.
- `luxsdk`: `WithCostTags` labels reach the gateway. They went out as
  `Lux-Cost-Tag`, which the gateway ignores; they now go as `Lux-Labels`.
  Lux records them as the request's own labels, shown in its request
  history, for reporting only: they are not a usage dimension and do not
  split a budget. The gateway keeps up to 8 valid pairs and drops the rest
  without refusing the call; the option's documentation gives the rule.
- `luxsdk`: a gateway error fills every field of `*Error`. The client read
  an older body shape, so `Code` and `RequestID` were always empty. It now
  reads the gateway's envelope: `Code` is `error.code` (`unauthenticated`,
  `model_not_found`, `rate_limited`, ...), `Message` the code's sentence,
  `RequestID` is `details.request_id`, and the new `Detail` field is
  `details.detail`, the developer's account of the failure. `Error()`
  adds the detail and the request id. Code that matched the older codes,
  such as `rate_limit_error`, matches the gateway's instead. Direct mode
  still reads the provider's own error shape.
- `llmdialect/lux`: an error that ends a stream fills `StreamError.Code`.
  The reader took the code from `error.type`, but the gateway's frame
  carries it in `error.code`, so a stream that failed midway reported no
  code. It reads `error.code` now, keeps `error.type` for an older
  upstream, and the new `Detail` and `RequestID` fields carry
  `details.detail` and `details.request_id`. `luxsdk.StreamError` is the
  same type.

### Security

- Built with Go 1.27.2 and golang.org/x/net v0.60.0, which fix GO-2026-6611, GO-2026-6612, GO-2026-6613 and GO-2026-6617.

## v0.94.0 - 2026-10-06

### Changed

- `authkit/oidc`: `HandleCallback` requires a verified ID token. A token
  response without one now goes to `/?auth_error=invalid_id_token` and sets
  no session; before, the session was built from the access token's claims
  alone, which nothing verified. OpenID Connect requires an ID token on
  every authorization-code exchange that asks for `openid`, so a relying
  party signing in against Latere's auth service, or any conforming issuer,
  sees no difference. One configured without `openid` in its scopes cannot
  sign in until it adds it.
- `authkit/oidc`: a session cookie over the 4096 bytes a browser stores for
  one cookie is refused instead of written. A browser drops a longer cookie
  without an error, which left the person signed out with nothing logged.
  At sign-in, `HandleCallback` goes to `/?auth_error=session_too_large`;
  `SetSession` returns an error, and a refresh that would outgrow the limit
  keeps the cookie the browser already holds and logs why.

## v0.93.0 - 2026-10-06

### Added

- `authkit/oidc`: `Client.ReadSession` reads the session cookie without
  refreshing it and without writing. It answers `ErrRefreshRequired` when
  the access token is within the refresh leeway of expiring and the session
  holds a refresh token, the same moment `SessionFromRequest` would
  refresh. A relying party that serves one browser from several replicas
  reads its API routes with it and refreshes on one route the page calls
  one request at a time, so two requests never spend one refresh token.
- `authkit/oidc`: silent sign-in. `/login?prompt=none` asks the issuer to
  sign the person in without a page when they already hold a session
  there. When the issuer answers `login_required` (or any other error) to
  such a login, `HandleCallback` goes back to `return_to` with no
  `auth_error`, as if nothing was tried. `HandleLogin` forwards `prompt`
  only with a value OpenID Connect defines (`none`, `login`, `consent`,
  `select_account`), and `FlowState.Silent` records a silent login.

### Fixed

- `authkit/oidc`: a page that loads several routes at once no longer signs
  the person out. Each request found the access token about to expire and
  refreshed the same rotating refresh token; the issuer took the second
  use for replay and revoked the session. `SessionFromRequest`, `BuildMe`
  and `UserFromRequest` now spend a refresh token at most once per
  process: concurrent requests share one refresh, and a request that still
  carries the spent token within 30 seconds is answered with the refresh
  already made. Requests that reach different replicas can still race;
  see `ReadSession`.
- `authkit/oidc`: a refresh that fails without the issuer refusing it (no
  connection, a timeout, a 5xx) wraps the new `ErrIssuerUnavailable` and
  no longer signs the person out: `BuildMe` and `UserFromRequest` keep the
  cookie, so the next request tries again. A refresh the issuer refuses
  wraps `ErrSessionExpired`, so `errors.Is` tells the two apart on the
  error `SessionFromRequest` returns.

## v0.92.0 - 2026-10-05

### Added

- `vendors/linkup`: a client for Linkup's web search API. `Search` sends
  one `Request`, the query with one of four depths (`flash`, `fast`,
  `standard`, `deep`) and an output type (ranked results, a sourced answer,
  or an object that follows a JSON Schema), optionally narrowed to domains,
  a date range and a result count, and returns a `Response` holding what
  that output type answers. A status other than 200 is an `*Error` with the
  status, Linkup's error code and message, the refused fields and the
  `Retry-After` wait, and it matches exactly one of `ErrBadRequest`,
  `ErrNoResult`, `ErrAuth`, `ErrInsufficientCredit`, `ErrRateLimited` and
  `ErrUpstream`, so a rate limit that passes is told apart from exhausted
  credit that does not. The API key never appears in an error, also where
  Linkup's error body echoes it. Requests go through `otel.HTTPClient`
  unless `WithHTTPClient` replaces it, and nothing is retried, since every
  search is billed.

### Changed

- `typesafeai` moves to `vendors/typesafe`, the directory that holds one
  client per third-party API, with its API unchanged. Import
  `latere.ai/x/pkg/vendors/typesafe`; the package name stays `typesafe`, so
  only the import path changes. The old path is removed, with no forwarding
  package.

## v0.91.0 - 2026-10-02

### Added

- `verdict`: the vocabulary every decision point shares when it decides
  whether an automated action runs. `Allow`, `Flag`, `Ask` and `Block`
  in their order; `Least`, under which a verdict outside the four counts
  as `Block`, so composition only narrows; `OnFailure`, which is never
  more permissive than `Ask`; and `Decide`, which applies a ceiling and
  random review sampling to a suggested verdict and returns the verdict
  with the probability, fixed before the action runs, that a person sees
  it. Recording that probability with each decision is what lets any
  decision source's error rate be estimated without bias. A harness that
  ranks verdicts itself should move to `Least`: ranking an unknown
  verdict by its index in a list makes it the most permissive.

## v0.90.2 - 2026-10-01

- OpenTelemetry Go v1.46.0, with its log modules v0.22.0, the slog bridge v0.20.1 and otelhttp v0.71.0, past GO-2026-6615 and GO-2026-6505. `otel` names its resource with semantic conventions v1.43.0, the SDK's own schema since v1.46.0; with v1.41.0 the two schemas conflict and telemetry export is disabled at start.
## v0.90.1 - 2026-10-01

### Fixed

- `llmdialect/openaichat` reads `native_finish_reason`, the provider's
  own finish reason an aggregator such as OpenRouter passes beside the
  normalized one. A native reason naming the output limit (`length`,
  `max_tokens`, `max_output_tokens`, `MAX_TOKENS`) is `max_tokens`
  whatever `finish_reason` says. OpenRouter reports a response cut at the
  limit inside a tool call's arguments as `tool_calls`, so the call
  reached the caller as complete with arguments that are not JSON.
- The `llmdialect/openaichat` stream decoder keeps the IR grammar for
  parallel tool calls whose arguments interleave: a call announced while
  the open call's arguments are not yet one JSON value waits, buffered,
  until they are or the stream ends, and its block then starts with what
  it received. It closed a call's block when the next call began, so
  arguments that arrived after for the earlier call were args deltas for
  a block already stopped, which a consumer that checks the grammar
  refuses. Calls that arrive one after another stream as before.

## v0.90.0 - 2026-09-27

### Fixed

- `hostsandbox.Driver.Preflight` looks for `bwrap` on Linux, the program
  the `bubblewrap` package installs. It looked for an executable named
  `bubblewrap`, which no package provides, so a Linux machine with
  Bubblewrap installed was refused. The refusal names the component
  `bwrap`, and `DefaultRemedies` keys its row `bwrap`, with install lines
  that still name the `bubblewrap` package. A consumer whose `Config.Look`
  mapped `bubblewrap` to `bwrap` can drop the mapping; one that adds or
  replaces that row through `Config.Remedies`, or calls
  `Remedies.NotReady` with `bubblewrap`, names `bwrap` instead.

### Changed

- `hostsandbox.Driver.Stop`, and `Discard` with it, also ends the
  processes a stage left running in its process group after its main
  process exited. It returned at once for a stage with a recorded exit
  status, so a consumer that wanted those processes gone had to parse the
  `pid:<pid>@<start>:<log>` handle and signal the group itself; it calls
  `Stop` instead. The group is signaled only while it provably is the
  stage's: its leader is alive with the handle's start time, or the leader
  is gone and a member of the group started no later than the stage was
  last known to run, which is when `Stop` last saw the leader or the
  modification time of the exit status file. A group formed later under a
  reused pid has only members started after that, so it is never
  signaled. A group whose leader was killed before it recorded a status,
  outside `Stop`, is left alone for the same reason, and a process that
  started its own session has left the group and is not reached. `Stop`
  now waits for the group to empty rather than for the status file, so a
  stage that exits on SIGTERM no longer costs the whole grace period. The
  exit status recorded before `Stop` is kept.
- `hostsandbox.Sandbox` states this for every driver: `Stop` ends every
  process the stage started that is still running, including one left
  after its main process exited, and `Discard` ends what `Stop` would.
  `hostsandboxtest.Run` holds every driver to it, which needs a new
  `Subject.Orphan` field: an argv whose main process exits zero at once,
  leaving a process that writes to stdout at least every 100 milliseconds
  for at least the given duration. A consumer's contract test sets it; the
  two new cases fail while it is nil.

## v0.89.1 - 2026-09-27

### Fixed

- `egress.Gateway` refuses a request inside a terminated tunnel whose
  `Host`, or `:authority` over HTTP/2, names another authority than the
  tunnel's, answering `421 Misdirected Request`. The request was dialed to
  the tunnel's host with that host's credentials swapped in and carried the
  other name upstream, so a front that routes by `Host` could deliver the
  credentials to another service. Hosts compare without case, and a missing
  port is 443.

## v0.89.0 - 2026-09-27

### Added

- `llmdialect/bridge.Model` carries a model's figures, so a model list
  can tell a client its window and its prices: `ContextWindow`,
  `MaxOutputTokens`, `InputModalities`, and `Pricing`, a
  `bridge.ModelPricing` of decimal strings per 1,000,000 tokens
  (`Currency`, `Input`, `Output`, `CachedInput`, `CacheWrite`); a price
  quoted per another count is the caller's to convert. `ModelList` and
  `ModelEntry` write them after the members each wire's clients read:
  OpenAI's as `context_window`, `max_output_tokens`, `input_modalities`
  and `pricing` (`cached_input`, `cache_write`); Anthropic's as its own
  `max_input_tokens` and `max_tokens` beside the same `input_modalities`
  and `pricing`; Google's as its own `inputTokenLimit` and
  `outputTokenLimit`, with no modalities or prices; the lux wire's as
  the OpenAI entry, since the lux dialect's JSON is snake case. Every
  pricing member writes `per: 1000000`. A zero figure or an empty price
  is left out, so an entry without figures renders byte for byte as
  before.

### Changed

- `llmdialect/openairesp`: the Responses frontend keeps a reasoning
  model's reasoning across turns, so a Responses client of the gateway
  no longer loses it on the way to an OpenAI Responses upstream. `include:
  ["reasoning.encrypted_content"]` sets `ir.Request.ReasoningReplay`
  instead of recording `include` loss. An input item of type `reasoning`
  that carries `encrypted_content` becomes an opaque block of dialect
  `openai-responses` and kind `reasoning` in the assistant turn where it
  stands, its JSON in the form `ir.Opaque` documents, so the backend
  replays it as the client sent it and the other backends drop it with
  `ir.LossOpaque` (`opaque`) instead of `reasoning`. A reasoning item
  without `encrypted_content` is still dropped with
  `ir.LossReasoningItems`: only the upstream's store could resolve it,
  and this surface stores nothing. `EncodeResponse` writes such an opaque
  block back as the output item it was, byte for byte, where it stands,
  and a thinking block right before it no longer gets a reasoning item
  of its own, since the item carries its summary. The stream does the
  same: the thinking block's `response.output_item.added` and summary
  deltas open the item, its `response.output_item.done` carries the
  item as it came, and `response.completed` lists it; a reasoning item
  without a thinking block before it gets an `output_item.added` with its
  id and an empty summary. The `output_item.done` of a thinking block is
  written when the next event arrives, not at its `block_stop`. The
  `added` frame names the item by a synthetic id, since the upstream's
  id arrives only with the item; take the item from the `done` frame.
  Opaque blocks of other dialects or kinds are still left out.

## v0.88.0 - 2026-09-27

### Added

- `llmdialect/ir.BlockOpaque`, a content block that carries one
  provider item verbatim for replay to the dialect that produced it:
  `Block.Opaque` holds an `ir.Opaque` with the producing `Dialect`, the
  item's `Kind` within it, and its JSON as `Raw`. A backend of that
  dialect writes `Raw` unchanged where the block stands; the other
  backends drop the block and record `ir.LossOpaque` (`opaque`), never an
  error. The lux dialect carries it both ways as `{"type":"opaque",
  "opaque":{"dialect","kind","raw"}}`, with `raw` as the JSON value
  itself, so a harness that stores sessions as lux JSON keeps the item
  byte for byte; `luxsdk.Opaque` and `luxsdk.BlockOpaque` re-export the
  vocabulary. `Raw` is kept in the form `encoding/json` writes (compact,
  with `<`, `>` and `&` escaped), which every later marshal leaves as it
  is; the lux decoder brings a body written by another encoder into that
  form. In a stream the block is one `block_start` whose header
  carries the payload, then its `block_stop`. The Anthropic, Chat and
  Responses frontends leave it out of the responses and streams they
  write, and the Anthropic stream shifts later content indices down past
  it so they stay dense. `ir.PrefixCacheKeys` hashes the block's
  dialect, kind and raw JSON after the fields every block contributes;
  keys of requests without opaque blocks are unchanged.
- `llmdialect/ir.Request.ReasoningReplay` asks for the model's reasoning
  in a form the next request of the conversation can carry back, which
  a reasoning model served over OpenAI Responses needs to keep its
  reasoning across turns. The `openairesp` backend then writes `include:
  ["reasoning.encrypted_content"]` (beside the logprobs member when that
  is asked too) and `store: false`, and keeps each reasoning item that
  comes back with `encrypted_content` as an opaque block of kind
  `reasoning`, from the response body and from the stream's
  `response.output_item.done` frame alike, after the summary's thinking
  block. Encoding a request replays such a block as its input item, and
  the thinking block right before it travels inside the item instead of
  being reported as `thinking` loss. A reasoning item without
  `encrypted_content` is not kept, so a caller that does not ask sees
  the same blocks and streams as before. The lux dialect carries the
  ask as `reasoning_replay`; the `anthropic` backend needs no ask, since
  its thinking blocks carry their signatures; the `openaichat` backend
  records `ir.LossReasoningReplay` (`reasoning_replay`).

## v0.87.0 - 2026-09-27

### Added

- `otel`: `SetRoute(ctx, route)` records the route of a request from inside
  the handler, for a router that learns it only by serving the request:
  behind middleware that copies the request, whose matched pattern never
  reached `Handler`, or nested under another router. The last call wins.
- `otel`: `UnmatchedRoute` (`unmatched`) is the label a service's own metrics
  and logs give a request no route serves.

### Changed

- `otel`: `Handler` decides one route per request after the handler returns:
  `SetRoute`, then `WithRouteTemplate`, then the matched `ServeMux` pattern.
  The span, the request metrics and the metrics hook all carry it. Before, a
  `ServeMux` inside the handler replaced the template on the request metrics,
  so a service mounted under `/` or `/v1/` reported that mount as the route
  of every request, and each service copied the request to hide the pattern.
  Drop that copy; a template now decides on its own.
- `otel`: a span with no route is named by its method (`GET`) instead of the
  operation passed to `Handler`, as the semantic conventions name it.
- `otel`: a route template or pattern without a path, such as a template
  returning `unknown`, gives no `http.route`. Return `""` for a request no
  route serves.

## v0.86.0 - 2026-09-26

### Fixed

- `otel`: `Handler` with `WithRouteTemplate` puts the template on the
  request metrics as `http.route` (`http.server.request.duration` and the
  request and response body size histograms), not only on the span. The
  metrics are recorded for every request, sampled or not, and until now a
  service with a hand-written router got route-named spans but request
  metrics with no route at all, because otelhttp takes metric attributes
  from the ServeMux pattern and its context labeler, never from the span.
  A service that adds `http.route` to `otelhttp.LabelerFromContext` itself
  can delete that code; until it does, the metrics still carry one
  `http.route`. Behind a `ServeMux` that matched the request, the metrics
  keep the mux pattern as before, and the template still names the span.

## v0.85.0 - 2026-09-26

### Changed

- `agentweb`: robots.txt, sitemap.xml, llms.txt and llms-full.txt are
  served with `Cache-Control: public, max-age=300`
  (`DefaultCacheControl`). Without it a CDN in front applied its own
  default and kept a replaced robots.txt for hours after a deploy. A site
  sets another value with the new `CacheControl` field on `Robots`,
  `SitemapOptions` or `LLMsOptions`; a value containing a line break is
  refused when the handler is built.

## v0.84.0 - 2026-09-26

### Added

- `agentweb`: robots.txt from configuration. `WriteRobots` and
  `RobotsHandler` render user-agent groups with their Allow and Disallow
  rules, the `Sitemap` lines, and `Signals`, a site's Content Signals usage
  preferences (`search`, `ai-input`, `ai-train`, each yes, no, or unset),
  written as a `Content-Signal` line inside the group. `Robots.Policy`
  prepends the Content Signals Policy text. The package states no
  preference of its own; every value is the site's configuration.
- `agentweb`: the page index and the sitemap. `Index` lists a site's public
  pages in reading order; `ParseIndex` decodes it from the JSON a static
  build writes, and a server can build the same struct in Go.
  `WriteSitemap` and `SitemapHandler` render it with `lastmod`, `priority`,
  and hreflang alternates: `SitemapOptions.HrefLang` writes a short code
  such as `zh` as `zh-Hans`, and `XDefault` names the x-default language.
- `agentweb`: llms.txt and llms-full.txt. `WriteLLMsTxt` and
  `LLMsTxtHandler` list the index's pages under their sections, linking
  each page's Markdown twin, optionally for one language. `WriteLLMsFull`
  and `LLMsFullHandler` stream every twin's body in reading order through
  an `Opener`; `FSOpener` reads them from an `fs.FS`, and the handler reads
  each once at startup so a missing twin fails there.
- `agentweb`: Markdown negotiation. `Negotiate` wraps a site's handler so a
  request whose `Accept` ranks `text/markdown` above `text/html` gets the
  page's Markdown twin, served by the site's own handler with its ETag and
  precompressed siblings, as `text/markdown; charset=utf-8`. Both
  representations carry `Vary: Accept`, and the HTML carries
  `Link: <twin>; rel="alternate"; type="text/markdown"`. A browser's
  `Accept` keeps HTML. `PrefersMarkdown` exposes the rule.

## v0.83.0 - 2026-09-26

- `luxsdk`: `DefaultBaseURL` is `https://api.latere.ai/v1/models`, Latere's
  Lux core under the platform origin, so `New("")` with no `LUX_BASE_URL`
  reaches a live deployment. It named `https://lux.latere.ai`, the retired
  hosted gateway, whose host no longer resolves. A caller that passes a base
  URL or sets `LUX_BASE_URL` is unaffected.

## v0.82.1 - 2026-09-25

- `s3`: an empty object is sent with `Content-Length: 0`. A zero-byte `Body`
  went out chunked with no length, which S3-compatible stores such as
  DigitalOcean Spaces refuse with `411 MissingContentLength`.

## v0.82.0 - 2026-09-24

### Added

- `oidc.Client.SwitchOrg` moves a session into another context without a
  second sign-in: it spends the session's refresh token with the `org_id`
  parameter the latere issuer honors, `""` being the personal context, and
  answers the session with the new token, organization and roles. The caller
  persists it with `SetSession`. A refusal is `oidc.ErrSwitchOrgRefused`.

### Changed

- A token minted from a service account's key is narrowed by its grants,
  as a personal access token's is. `authkit.TokenUseServiceAccountKey`
  (`"sak"`) names the class and `authkit.NarrowedByGrants` the classes
  grants narrow; `authz.ParseGrants`, `authz.Restrict` and the JWT
  validator read both. A service whose validator does not set
  `Config.ReadsGrants` now refuses a service account key's token that
  carries grants, as it refuses a personal access token's: set it and apply
  `authz.Restrict` where the service decides.

## v0.81.0 - 2026-09-23

### Changed

- `oidc.Client.HandleLogout` builds the `post_logout_redirect_uri` on the
  origin of the configured `RedirectURL`, not on the request's `Host` and
  `X-Forwarded-Proto`. Sign-in only completes on that origin, so this is the
  address a signed-in person is on, and it is no longer one a request can
  set. A client whose `RedirectURL` is relative keeps the old derivation. A
  `POST` is now answered 303 rather than 302.
- `oidc.Client.HandleLogoutNotify` refuses, with 400 and without clearing
  the session, a request whose `Sec-Fetch-Dest` names anything other than a
  frame, so a link or an image on another page can no longer sign a person
  out. A request without the header is answered as before. A relying party
  that sets `frame-ancestors` or `X-Frame-Options` must admit the auth
  service's origin on this path, or the frame is refused and the endpoint
  never runs.

## v0.80.0 - 2026-09-20

### Fixed

- `authkit/issuertest.New` writes the issuer before its listener serves. A
  server under test that fetched the discovery document straight after `New`
  read the issuer on a server goroutine with no ordering against the write,
  which the race detector reported.

### Added

- `typesafeai`: the core TypeSafe API Go client, moved from
  `github.com/latere-ai/typesafe-ai-go-sdk` with unchanged behavior. Import
  `latere.ai/x/pkg/typesafeai`; the package name remains `typesafe`.

## v0.79.0 - 2026-09-19

### Added

- `egress/placeholder`: `Mint`, `Is` and `Prefix`, the placeholder
  primitives as a standard-library-only subpackage. A package that must not
  depend on the gateway (a control plane's exported manifest or egress
  compiler) imports it alone. `egress.MintPlaceholder`, `egress.IsPlaceholder`
  and `egress.PlaceholderPrefix` are unchanged and delegate to it.

## v0.78.0 - 2026-09-19

### Added

- `oidc.Me.Roles` exposes role hints from the current access token. Consoles
  can update navigation after token refresh without reading stale roles from
  the login cookie or making another identity request. API authorization
  still verifies the access token.

## v0.77.1 - 2026-09-19

### Fixed

- `authz.Client` no longer reuses a cached decision after claims, workload,
  resource policy, issuer, subject parts, caller IP, or user-agent change.
  Cache identity covers the exact serialized request except its correlation
  ID; unencodable requests fail closed even when an older allow is cached.

## v0.77.0 - 2026-09-19

### Removed

- `scopes`, the registry of OAuth scopes the auth service issues. Auth
  issues only the four standard OIDC scopes and advertises them itself;
  every product scope is owned by the product that checks it, so a shared
  registry had nothing left to hold. Callers that named the OIDC constants
  use the literal `openid`, `email`, `profile` and `offline_access`.

## v0.76.0 - 2026-09-18

### Fixed

- The egress gateway no longer refuses a sandbox whose token was minted more
  than a day ago. Since v0.71.0 `egress.TokenAuth` applied the family's
  24-hour age bound to the tokens it verifies, so a sandbox running longer
  than a day was answered `407 Proxy Authentication Required` on every
  request it proxied, until the next re-mint replaced its token. The token
  was valid: it was days from its expiry, and nothing but its issue time was
  wrong with it.

  A token the gateway verifies is a workload credential, and the plane that
  issued it re-mints it on that plane's own schedule, so its `exp` is its
  bound and its age is not. The gateway now reads `exp` alone.
  `egress.TokenAuthOptions.MaxTokenAge` puts an age bound back for a
  deployment that wants one; zero, the default, is no bound.

## v0.75.0 - 2026-09-17

### Added

- A personal access token can now be narrower than the person who holds
  it. The key's holder chooses what it may do when they create it, the
  grants ride on every token it mints as RFC 9396's
  `authorization_details`, and a service that takes this version enforces
  them.

  What a service gets:

  - `jwt.Config.ReadsGrants` turns the reading on. A verified token then
    hands back `Identity.TokenUse` and `Identity.Grants`, beside the
    subject and the roles it always carried.
  - `authz.Restrict(core, decision, request, grants)` narrows one
    decision by them: an allow becomes a deny with reason `grant` when no
    grant covers the request, and a deny is never turned into an allow. A
    grant is a restriction and never authority, so a grant on a resource
    the person cannot reach still reaches nothing.
  - An endpoint written on `authz/server` applies it already. Bump the
    package and the narrowing is there, with no option to switch it off.
  - `authz/conformance` runs one more case under `WithVocabulary`: a
    token granted one action on one resource is refused every other
    action on it and that action anywhere else.

  **A scoped token is refused until the service sets `ReadsGrants`.** The
  flag is off by default, and a token carrying grants is answered with a
  401 whose reason is `grants_unread`. That is deliberate: the claim says
  what the credential may *not* do, so a service that reads the token and
  applies nothing grants more than its holder asked for, and silently. A
  refusal is visible; an ignored restriction is not. Set the flag once
  the conformance run passes.

  A token that is not a personal access token is unaffected, whatever the
  claim says, and a service that never sets the flag keeps verifying
  every token it verified before.

- `jwt.Validator.Warm(ctx) error` reads every configured issuer's key set
  once, for a process that would rather pay for the fetch at start-up
  than have the first request pay for it. Call it from a start-up hook or
  a readiness probe; calling it is optional, and a validator that was
  never warmed fetches on the first token exactly as before.

  It is idempotent: warming again inside `CacheTTL` reads the cache and
  reaches no network, so a probe on a schedule costs one fetch per TTL.
  The return is a report and not a verdict — an issuer that did not
  answer is named, every other issuer is still warm, and the validator
  verifies either way.

- `authz.Vocabulary.WithLabels(map[string]string)` and
  `Vocabulary.Label(kind)` give a resource kind the name a person reads,
  so a picker can group by function without anybody hard-coding the
  headings. `SandboxSet` is a type name; `Sandbox sets` is a heading. A
  vocabulary that declares no label renders as its kind, and
  `NewVocabulary`'s signature does not change.

### Changed

- `authz/conformance` drives one more case under `WithVocabulary`, so a
  suite that passed on the previous version can go red on this one. The
  case sends a personal access token granted one action on one resource
  and requires a deny for every other action on it and for that action
  anywhere else. An authorizer that answers `allow: true` to those fails.

  What to do about it depends on how the authorizer is written. An
  endpoint on `authz/server` needs nothing: bump the package and the
  narrowing is applied for you. An authorizer written by hand calls
  `authz.Restrict(vocabulary.Core, decision, request, grants)` on its own
  answer, with the grants from `authz.ParseGrants(request.Claims)`. A
  core that decides locally with `authz.Policy` does the same, and must
  fill `Request.Claims` from its verified token: a request built with
  empty claims restricts nothing.

  The case is silent without `WithVocabulary`, because the grants name an
  action qualified by its core and there is no core to qualify with.

- `authz/stub`, told a vocabulary, now narrows an allow by the grants the
  request carries, the way a conforming endpoint does. A stub told no
  vocabulary answers its rule table alone, unchanged.

### Removed

- `authkit.Identity.AgentID`, and its `agent_id` JSON tag. The auth
  service stopped issuing a delegated-agent claim when the identity work
  settled what an agent is: an agent is a service account, and the acting
  agent is a column a product keeps beside the bearer, not something a
  verifier hands out. The field had no reader anywhere in the family,
  checked by grep across every repository, so nothing to do: a service
  that never read it is unaffected, and one that set it deletes the
  assignment.

  A test now reads every non-test Go file of this module and fails on a
  word the identity work retired: `agent_id`, `grantor_id`, `"act"`,
  `actor: true`, `/tokeninfo`, `/userinfo/permissions` and
  `/v1/tokens/exchange`. Test files are exempt, because a test that mints
  a token carrying a retired claim is how a package proves it refuses
  one.

## v0.74.0 - 2026-09-17

### Added

- `jwt.Config.Now func() time.Time` is this node's clock. Nil is
  `time.Now`, which is what a service wants and what every existing caller
  gets; a caller supplies one to run the validator on a clock it moves.

  It is the one clock the validator reads: the `exp`, `nbf` and `iat`
  windows, the key set's cache TTL, and the back-off that bounds how often
  a `kid` miss may force a refresh. A validator handed a clock therefore
  reaches no real time at all, so a test can mint a token, verify it, move
  the clock past its `exp` and see it refused, and move the clock past
  `CacheTTL` and see the refetch a node would make.

- `jwt.ErrIssuerUnavailable`, reason `jwt.ReasonIssuerUnavailable`
  (`issuer_unavailable`), is an issuer whose key set could not be read: its
  discovery document or its JWKS endpoint did not answer, and no cached set
  was held to answer in their place. The fetch failure was unclassified
  before, so `jwt.ReasonOf` read the empty string and a caller could not
  tell an unreachable issuer from anything else; it now carries the
  family's word for the row.

  The stale-on-error fallback is unchanged: a cached set is an answer,
  however stale, and is still served, so this refusal is the one a node
  holding nothing gives. A discovery document refused under OIDC 4.3 keeps
  its own row rather than reading as the issuer being out of reach: the
  issuer answered, and what it said was refused.

- `jwt.ParseHeader(token) (jwt.Header, error)` reads a compact JWT's JOSE
  header: `Alg`, `KID` and `Typ`. It verifies nothing and reaches no
  network, and it is the header `jwt.Validator.Validate` reads for itself,
  so a caller holding its own key sets can select a key by the `kid` the
  token names rather than trying every key it holds. A token that is not
  three segments, or whose header is not base64url JSON, is
  `jwt.ErrMalformedToken`.

### Fixed

- Security: a discovery document must name the issuer it was fetched from.
  `Config.Issuers` discovers each issuer's key set at
  `<issuer>/.well-known/openid-configuration` and followed the document's
  `jwks_uri` whatever issuer the document named. A document served under a
  trusted issuer's URL could therefore name another party and hand this
  node that party's key set, and that set then verified tokens minted in
  the trusted issuer's name: key substitution, with the trusted URL as the
  only thing an operator had checked.

  The document's `issuer` is now compared to the configured issuer,
  trailing slashes aside, before anything else in the document is read
  (OpenID Connect Discovery 4.3). A mismatch, and a document that names no
  issuer at all, is `jwt.ErrBadDiscovery`, reason `issuer`, and no key of
  that document's `jwks_uri` is ever fetched.

  This reaches the `Config.Issuers` path alone, which is the only path that
  discovers: `Config.Issuer` is configured with its `Config.JWKSURL`
  directly and never read a discovery document. An issuer whose document
  names itself, which is what the family's issuers publish, is unchanged.

## v0.73.0 - 2026-09-17

### Changed

- One rule decides which key verifies a token, on every path, and one
  reason says when no key does. The `kid` names the key: the key declaring
  it, or a key declaring no kid at all, since a key published without a name
  can be reached no other way. A token carrying no `kid` leaves the choice
  to the set, which only a set holding exactly one key can make. Anything
  else, a kid the set does not hold or a choice between keys, is
  `jwt.ErrUnknownKey`, reason `unknown_key`.

  On the JWKS path this removes a fallback. A kid that matched nothing was
  tried against every key of the set in turn, so a token could name one key
  and be admitted by another: a claim about the issuer's set that the issuer
  never made. A kid miss still forces one refresh of the set first, so a key
  just rotated in at the issuer is picked up rather than refused. A
  single-key set, which is what the family's issuers serve, is otherwise
  unchanged.

  On the local path this changes a reason. A token of `Config.LocalIssuer`
  naming a kid the local set does not hold was `ErrInvalidSignature`, which
  said a signature had failed when no key had been asked.

  Once the key is chosen, only its own verdict counts: a signature that does
  not check out against it is `ErrInvalidSignature` and not the other
  refusal, so the key a rotation replaced does not get to verify in the
  newer key's place. A caller that relied on the fallback sees `unknown_key`
  where it saw `invalid signature`. Both are refusals, so nothing that was
  admitted before is refused now except a token naming a key nobody
  published, and nothing that was refused is admitted.

## v0.72.0 - 2026-09-17

### Added

- `jwt.Config.Issuers []string` is a list of issuer URLs to trust beside
  `Config.Issuer`, for a node whose deployment reads its trusted issuers as
  a list. A token's `iss` must name one of them, trailing slashes aside.
  Each issuer's key set is discovered from the issuer itself, at
  `<issuer>/.well-known/openid-configuration`, so no JWKS URL is configured
  per issuer, and each set is fetched and cached per issuer. Each issuer
  answers for its own tokens alone: trusting two issuers does not pool
  their keys, and a token naming one issuer and signed by another's key is
  refused. `Config.Issuer` keeps its own `JWKSURL` and is trusted beside
  the list; with the list empty nothing changes at all.

  One order differs in this form, and only in it: an `iss` that names no
  trusted issuer is refused as the issuer before the signature is weighed,
  because the issuer is what selects the key set. The single-issuer form
  still checks the signature first.
- `jwt.Config.LocalKeys []jwt.LocalKey`, each a `{KeyID, Key}`, holds more
  than one key for `Config.LocalIssuer`. That is what a rotation needs: the
  newer key signs while the older still verifies, so tokens minted before
  the rotation are read until they expire rather than refused the moment
  the key changes. A token's `kid` selects the key that must verify it, so
  a kid the set does not hold is refused rather than tried against every
  key the node holds; a key that declares no `KeyID` answers whatever kid a
  token names, as the one-key form does. `Config.LocalKey` and
  `Config.LocalKeyID` are that one-key form, unchanged, and the two may be
  given together.

## v0.71.0 - 2026-09-16

### Added

- `jwt.Config.ClockSkew` is the tolerance on `exp` and `nbf` for the
  difference between the issuer's clock and this node's: a token is read
  until the skew past its `exp`, and from the skew before its `nbf`. Two
  clocks that disagree by seconds were refusing each other's tokens at the
  edges with nothing a caller could set. It is zero by default, so nothing
  a caller verified before verifies differently. It widens those two
  claims and nothing else: not `MaxTokenAge`, which is how long a token
  stays a credential on this clock alone, and not a token of
  `Config.LocalIssuer`, which was stamped on this clock and has no second
  clock to reconcile.

### Changed

- An issuer's `iss` is compared with trailing slashes trimmed on both
  sides, so an issuer that publishes `https://x` and stamps `https://x/`
  is one issuer rather than two. A deployment could not reconcile that
  from outside: the claim is the issuer's to stamp and the configuration
  is the operator's to write. `Config.Issuer` and `Config.LocalIssuer` are
  both matched this way, nothing else about the URL is normalised, and a
  path is still a path, so `https://x/realm` is a different issuer.
  `Claims.Iss` is unchanged: it is handed back exactly as the token
  carried it.

### Added

- `authkit/jwt` carries a reason table. Every refusal is a `*jwt.Error`
  holding a `jwt.Reason`, and `jwt.ReasonOf(err)` reads it through any
  number of wraps, so a service writes the family's word for a refusal
  instead of inventing one: `malformed`, `signature`, `issuer`,
  `audience`, `expired`, `nbf`, `size`, `iat`. The sentinels keep their
  identity and their text, so `errors.Is` and every message are what they
  were. `ErrUnsupportedAlg` reads as `signature`, because an algorithm no
  key of the set can answer is what a caller learns as a signature that
  did not check out, and `ErrNoToken` carries no reason, because nothing
  arrived to refuse.
- `jwt.Config.MaxTokenBytes` is the size above which a token is
  `jwt.ErrTokenTooLarge`, checked before the split so nothing large is
  decoded. A bearer token is a credential, not a document. The default is
  `jwt.DefaultMaxTokenBytes`, 8 KiB, past every token the family's
  issuers mint; a negative value is no bound, for a caller whose tokens
  are larger.
- `jwt.Config.MaxTokenAge` is how old `iat` may be before a token is
  `jwt.ErrTokenTooOld`, whatever `exp` it carries, so an issuer that
  mints a long-lived token does not thereby mint a credential that
  outlives the day it was issued in. The default is
  `jwt.DefaultMaxTokenAge`, a day; a negative value is no bound.
  `jwt.Config.RequireIssuedAt` refuses a token that stamps no `iat` at
  all, for a caller whose issuers always stamp one; without it a token
  with no `iat` has no age and verifies as it always did. An `iat` of 0 is
  not an absent one: it names the epoch, so it is ancient.
- `jwt.Config.LocalIssuer`, `LocalKey` and `LocalKeyID` verify one
  issuer's tokens against a configured key with no JWKS fetch: the tokens
  a process mints for itself, and a stub issuer a test stands up with no
  server. A token naming the local issuer is checked against that key
  alone, under the kid `LocalKeyID` names, and is not checked against
  `Config.Issuer`; every other token takes the JWKS path unchanged. `New`
  panics on a local issuer configured without a usable key, because such
  a verifier would refuse its own tokens as bad signatures, which is a
  wiring mistake and not a verdict.

These are the family's C5 (`latere-ai/specs`,
`decisions/2026-09-13-one-platform-open-cores.md`): the options Origo's
verifier has and this one lacked, so that one verifier serves every core.
ES256 beside RS256, the fourth of them, shipped in v0.66.0.

### Changed

- The two new bounds are refusals a caller that configures neither did not
  have: a token above 8 KiB, and one whose `iat` is more than a day old
  under an `exp` that is still in the future. Set `MaxTokenBytes: -1` or
  `MaxTokenAge: -1` to keep the old behaviour exactly.
- `Validator.Validate` decodes the payload before it chooses the keys,
  because the `iss` it carries is what selects them. A token that is both
  malformed in the payload and wrong in the signature now reads as
  `ErrMalformedToken` where it read as `ErrInvalidSignature`, and it no
  longer reaches the key set. Every other order is unchanged.

## v0.70.1 - 2026-09-16

### Fixed

- `authz/server` routed every action whose name ends in `.list` to
  `Options.Lister` and answered 400 where none was configured, so a core
  whose list actions answer decisions could not use the scaffold without
  a Lister that decides and renders. That rule was Origo's `repo.list` —
  a directory page of repositories and a cursor — generalised from the
  one core that has one. The contract's own rule is the opposite: a list
  action answers a decision whose `Filter` narrows the core's list, which
  is what Cella's five list actions and Lux's four do. The verb no longer
  routes anything. Every action of the vocabulary reaches `Decider`, a
  list included, and its decision is written as a decision, `filter` and
  all; a page is what a core declares by name.
- `server.Options.PageActions []string` is that declaration: the actions
  whose answer is a page of the core's own shape. Each is routed to
  `Options.Lister`, which is now required only when `PageActions` names
  one. Origo keeps its directory with `PageActions: []string{"repo.list"}`;
  a core whose lists are decisions sets neither field and drops the
  Lister it only had to satisfy the routing. `New` panics on a
  `PageActions` with no `Lister`, and on an entry the `Vocabulary` does
  not name, beside the two wiring panics it already had.
- `conformance.WithPageActions(actions ...string)` tells a run which
  actions answer pages: those are checked for the 200 and a JSON object,
  because the contract fixes no field of a body whose shape is the core's
  own, and every other action is checked for a decision. A run that does
  not call it accepts either shape for an action whose verb is list, so
  an authorizer of either kind passes. `WithPageActions()` with no action
  is a declaration too: every action, a list included, answers a
  decision.

### Changed

- `authz.IsList` is a vocabulary helper and no longer a routing rule. It
  still reports whether an action's verb is list, which the cores and the
  conformance suite read; what an action answers is
  `server.Options.PageActions`.
- The `latere.authz.decisions` counter records `result=list` for an
  action of `PageActions` alone. A list action that is decided is counted
  `allow` or `deny` with its reason, like every other decision.
- `stub.WithAction` is the stub's half of `PageActions`, and its
  behaviour is unchanged: an action registered there answers a page, and
  an action left unregistered answers from the rule table whatever its
  verb, `Rule.Filter` included.

## v0.70.0 - 2026-09-16

### Added

- `authz.Vocabulary`, a core's action table as data, read by the client,
  the endpoint and the conformance suite instead of copied into each
  (latere-ai/specs
  `infrastructure/identity/id-11-one-authorizer-library.md`, design (c)).
  A core declares `authz.NewVocabulary("origo", authz.Action{Name:
  "repo.read", Kind: "Repository"}, ...)` once, in a package it publishes
  at its module root, and gets `Known`, `Kind` and `Kinds` over it;
  `NewVocabulary` refuses a table that is no map from action to kind, so
  a duplicate name or a row with no kind is an error where the table is
  written and never at run time. `authz.IsList` names the one action
  whose answer is a page rather than a verdict. Set it as
  `authz.Options.Vocabulary` and `Client.Authorize` refuses an action
  outside it before the wire, as `*authz.UnknownAction` and never as an
  `*Unavailable`: a typo in a core is caught by that core's own tests, it
  is not retried, and no core fails closed on it. A client that sets none
  behaves exactly as before.
- `conformance.WithVocabulary(v)`, which drives a case per row of a
  declared table rather than the rows somebody wrote out by hand, and
  adds the one check a hand-written list cannot support: an action
  outside the table answers 400 and never a deny. `WithActions` stays for
  an endpoint that is not a core's, and a run that uses it is unchanged.
  A list action's answer is a page of the core's own shape, so the check
  there is the 200 alone.
- `stub.WithVocabulary(v)`, so the stub authorizer a test tier runs
  refuses an unknown action with the 400 the endpoint will, rather than
  answering it from the rule table.
- `authz/server`, the endpoint half of the contract, so an authorizer is
  written once (same leaf, design (b)). `server.New(server.Options{...})`
  is an `http.Handler` that owns the bearer — the current token or its
  successor, compared in constant time, so a rotation is two deploys and
  no outage — one body bound (`DefaultMaxBody`, 64 KiB, overridable), the
  decode into `authz.Request`, the validation of the action and the
  resource kind against the vocabulary, the probe rule, the failure
  mapping and the `{result, reason}` counter. What you write is
  `Decider.Decide(ctx, req) (authz.Decision, error)`, and
  `server.ErrUnavailable` — or `server.Unavailable(reason)`, which names
  the reason the 503 is counted with — for the answers your state cannot
  give: no snapshot, a snapshot too stale for this action. The handler
  renders it as the 503 a core reads as authorizer_unavailable and never
  as an allow. `server.Lister` answers an action whose reply is a page of
  your own shape; the handler writes what it returns and names nothing
  about it. Two rules it owns rather than trusting a decider with: an
  action outside the vocabulary is a 400, not a deny, and the reserved
  probe id is denied before the routing, a list action included.
  `conformance.Run` against a `server.New` over a four-line decider
  passes every rule of the contract.

### Changed

- `conformance.Action` is an alias of `authz.Action` rather than a type
  of its own, so a vocabulary declared once is passed to `WithActions`
  unchanged. `go vet` now reports an unkeyed literal of it, because the
  type is another package's: write `conformance.Action{Name: "repo.read",
  Kind: "Repository"}` where you wrote `conformance.Action{"repo.read",
  "Repository"}`. The fields, their order and the wire are unchanged.
- The stub authorizer denies the reserved probe id before it builds an
  answer registered with `stub.WithAction`. Such an answer is a page and
  carries no verdict, and the rule that the probe is denied for every
  subject and action binds every action. A test that asserted a page for
  the probe id on a registered action now reads a deny; every other
  request is answered as before.
- `pkg/provenance`, the family's answer to "on whose behalf did this service
  act, and by what path did the call arrive" (latere-ai/specs
  `infrastructure/provenance.md`). The verified edge — the first service that
  validated the person's token — calls `provenance.Stamp` once, which puts
  three members in the W3C Baggage header that already rides every hop:
  `initiator.sub` (the issuer-qualified subject `<iss>|<sub>`, rendered by
  `authz.Subject`), `initiator.iss` and `entry` (the front door's host).
  Every service after it calls `provenance.From`, and never sets. The carrier
  needed no work: `otel.Bootstrap` has installed a composite
  `TraceContext`+`Baggage` propagator all along, so what was missing was a
  producer.

  `provenance.Attrs(ctx)` and `provenance.SpanAttrs(ctx)` emit the same three
  keys on a log line and on a span, so a reader who learns the vocabulary in
  one place finds it in the other. `provenance.Audit` and
  `provenance.AuditAttrs` write the durable record: one `slog` record at info
  with a fixed `audit=true` attribute, plus `action`, `resource` and
  `outcome`. `at`, `service`, `trace_id` and `span_id` are already on every
  record from `otel.SetupLogs`, so the helper adds nothing that exists.

  `provenance.Assert(ctx, id, issuer)` is for a hop that verifies a person's
  token behind an edge that already stamped: it returns a `*MismatchError`
  wrapping `ErrInitiatorMismatch` when the two subjects disagree, which the
  caller answers with `400 invalid_request` and one security event naming both
  values. It never overwrites and never silently accepts. A service, agent or
  dev principal asserts nothing: unattended work has no initiator, and the
  absence of the members is the correct record of it.

  Nothing here is authority. Baggage is unauthenticated, it grants nothing,
  and forging it buys a misleading log line and no access. So nothing here
  fails a call either: `Stamp` returns `ctx` unchanged and logs at warn when a
  value cannot be encoded or the edge passed no issuer — `authz.Subject`
  renders an empty issuer as `|<sub>`, and half an initiator is not an
  initiator — and `From` reports `ok` false rather than an error.

  Two notes for readers of the spec:

  - `Stamp` and `Assert` take the `issuer` as an argument, which the spec's
    sketch does not show. `authkit.Identity` carries no issuer — the claim is
    verified by `jwt.Validator` and stops there, since
    `Claims.authenticated()` copies only the embedded `Identity`. The spec's
    own member table names two sources for `initiator.sub`, the identity's
    `Sub` *and* the issuer, so the edge supplies the issuer it verified
    against. `Assert` needs it for the same reason: comparing bare subs alone
    would accept a same-sub, different-issuer contradiction, which is the one
    thing the rule exists to catch.
  - The fields are `initiator.*`, not `pkg/audit`'s `Actor{Type, PrincipalID,
    OwnerSub}`. `pkg/audit` is untouched and unimported: the spec calls the
    two layers rather than two standards, and leaves re-expressing `Actor` to
    whoever next touches that package. `actor` stays the family's name for
    the one-hop token kind, so `initiator` is the word for metadata that
    grants nothing.

## v0.69.0 - 2026-09-16

### Added

- `authkit.Identity.PreferredUsername`, `.OrgSlug` and `.OrgName`, the
  issuer's display labels for the person and for the active organisation
  (latere-ai/specs `infrastructure/identity/id-06-code-control-plane.md`,
  "The origo-web repoint: the token carries the labels"). Once the auth
  service stamps `preferred_username`, `org_slug` and `org_name` on an
  actor token, `jwt.Validator.Validate` and `jwt.ParseUnverified` both
  surface all three, so a service names the owner of a resource from the
  token it has already verified instead of asking the issuer for a handle
  or an organisation name. Each claim is optional and its field is empty
  without it: `PreferredUsername` until the person claims a handle,
  `OrgSlug` and `OrgName` whenever `OrgID` is empty. They are display only
  and confer nothing — the membership a service decides from stays `OrgID`
  and `Roles`. A claim carrying a non-string value is `ErrMalformedToken`,
  the refusal `org_id` and `email` have always had; none of the three
  decodes a number or a list to an empty field.

## v0.68.0 - 2026-09-15

### Added

- `llmdialect/bridge`, the translation layer between LLM provider API
  dialects as an import (latere-ai/specs
  `infrastructure/pkg/pkg-08-llmdialect-bridge.md`; Lux spec 021): what
  a proxy writes around a `llmdialect` codec pair, taken out of the Lux
  gateway so a program translates requests, responses, and streams with
  no gateway running. `Open(from, to, Options)` pairs the codecs of two
  dialects and is `Unsupported` for a dialect with none; `Request`
  decodes, writes the upstream's model name, encodes, and returns the
  loss report with the caller's entries in it, nil when nothing was
  lost; `Response` writes the caller's name back and returns the usage
  normalised so input never counts cache reads; `Stream` relays event by
  event with `FirstByte`, `Flush`, and `Fail` hooks, the name on
  `message_start`, and the last value of each usage member; and
  `StreamResponse` re-emits one JSON body as the caller's events. Around
  the pair, in each of four wires (`WireOpenAI`, `WireAnthropic`,
  `WireGoogle`, `WireLux`): `Envelope` and `ParseEnvelope` for the error
  shape, `ErrorFrame` for the frame that ends a stream which failed past
  its first byte, `GoogleStatus`, `ModelList` and `ModelEntry` over
  `Model`, whose zero fields are what each API writes for a model
  without that datum (the display name is the name, the owner `owner`,
  the creation time the epoch), `CountTokens` and `CountBody` for a count
  the upstream cannot answer, with `CountTokensFor` naming the body's
  dialect where a wire carries more than one request shape, and `UsageOf` and `NewUsageScanner` for the
  usage members of a body or of a stream as it is relayed, SSE or JSON
  array. The byte edits `Probe`, `SetModel`, `SetModelInFrame`,
  `SetIncludeUsage`, and `RemoveMember` change one member of a body and
  no other byte, and `RemoveMember` now reads a key with an escaped
  quote correctly where the gateway's copy did not. Every failure is an
  `*Error` with one of seven codes, one sentence each, the codec's words
  in `Detail`, the codec's error under `Unwrap`, and, for
  `DecodeRequest`, the refusal scope that `Scope` reports. Two of the
  spec's open questions are taken at their written defaults: `Response`
  keeps its loss slot, nil with today's codecs, so a codec that reports
  response-leg loss does not change the signature; and
  `CountBody(WireGoogle, n)` renders Google's own `{"totalTokens":n}`,
  written because the wire is otherwise complete and to be removed if no
  second consumer appears. The goldens under `testdata/` are the
  gateway's own bytes: every envelope, frame, list, entry, and count
  body, and every dialect pair's request, response, stream, and
  re-emitted-events leg, so the swap Lux spec 021 carries is a diff and
  not a judgement.
- `llmdialect/ir.Request.CacheKey`, the caller's prefix-cache key:
  requests that share it share a cacheable prefix, so whoever sits in
  front of the engine can keep them on the replica whose cache holds it.
  It is routing information for that layer, not a member for the
  engine, and no backend emits it: the IR cannot tell a caller's own key
  from one this layer derived, and a derived key that changes every
  turn would steer an upstream's own cache routing worse than no key.
  The frontends fill it from the signal each wire has. Responses:
  `prompt_cache_key`. Chat: `prompt_cache_key`, else vLLM's `cache_salt`
  extension; both are known request keys now rather than unknown-field
  loss, and `cache_salt` is still recorded as `ir.LossCacheSalt` because
  the partition it puts on the engine's cache has no IR member and does
  not reach the upstream. Messages, which has no key member: the
  breakpoints its `cache_control` blocks mark, as the lowercase hex
  SHA-256 of the system and message content up to and including the
  last one, so two requests that share that prefix share the key
  whatever follows. `ir.PrefixCacheKeys` is that hash, documented byte
  for byte (role, type and the block's content fields, each as a
  netstring) and fixed, and returns one key per breakpoint in order so
  a router can fall back to a shorter prefix. The lux dialect carries
  the field as `cache_key`, verbatim and never derived, since a lux
  caller names its own.

### Changed

- `llmdialect/ir.Usage.CacheReadInputTokens` and `CacheWriteInputTokens`
  are `*int64`: nil when the backend reported no such figure, a pointer
  to the count, zero included, when it did. They were plain integers,
  so an engine without per-request cache accounting (an
  OpenAI-compatible server that writes no `prompt_tokens_details`)
  decoded to zero, and the Anthropic frontend then wrote
  `cache_read_input_tokens: 0` and `cache_creation_input_tokens: 0`,
  which a Messages-API client reads as a measurement that found nothing
  cached, the opposite of "not measured". Now the `openaichat` and
  `openairesp` backends set the read count only when
  `prompt_tokens_details.cached_tokens` (Chat) or
  `input_tokens_details.cached_tokens` (Responses) is present, and never
  a write count, since neither wire has one; the `anthropic` backend
  sets each from its own member when present, on `message_delta` as
  well as `message_start`, where a later zero never erases a count
  already reported; the `anthropic` frontend omits each key whose count
  is nil and writes it, zero included, when it is not, on the response
  body, `message_start`, and `message_delta` alike; the OpenAI-shaped
  frontends keep writing `cached_tokens` as 0 for nil, since those wires
  always carry the member and their readers take 0 as "no cache read".
  `lux.Usage` (and so `luxsdk.Usage`) carries the two as `*int64` with
  `omitempty`, as it already carries `cost_usd_micro`: nil is no key, an
  explicit zero travels as `0`. `bridge.Usage` is unchanged, a floored
  total for a meter. What to do about it: a consumer that read the two
  fields dereferences them after a nil check, nil meaning unknown; one
  that built an `ir.Usage` or `lux.Usage` literal takes the address of
  the count; and a `==` between two `ir.Usage` values now compares
  pointers, so compare members or use `reflect.DeepEqual`.

### Fixed

- `llmdialect/openaichat`: the backend reads a model's thinking under
  `reasoning` as well as `reasoning_content`, on `choices[].message` and
  on stream deltas alike. vLLM's OpenAI-compatible server names the
  member `reasoning` in some versions, and the codec read only the
  original spelling, so a caller behind such a server saw the answer
  with no thinking block and no thinking deltas, indistinguishable from
  a model that did not think. `reasoning_content` wins when a body
  carries both, and a `reasoning` member that is not a string is ignored
  rather than failing the decode. The frontend still writes
  `reasoning_content` only.

## v0.67.0 - 2026-09-14

- `authkit/jwt.Scopes(raw)` decodes the `scp` claim of a product-local token in one place, so a service that mints tokens for its own seams (rule R4) reads their scopes through the shared helper instead of re-declaring `{scp []string}` at each call site. The family identity still carries no scope (rule R9); this centralises the decode, not the meaning.

## v0.66.0 - 2026-09-14

### Added

- `authkit/jwt` verifies ES256 beside RS256 (latere-ai/specs
  `infrastructure/open-cores.md`, C5; Lux spec 006): a token whose header
  names `alg: ES256` is checked against the key set's `kty: EC`, `crv:
  P-256` keys, an RS256 one against its RSA keys, and never the other way
  round, so a signature is not tried against a key of the other family.
  Any other `alg` is still `ErrUnsupportedAlg`, and a key of another type
  or curve is skipped as a non-RSA key was. `issuertest.WithES256` is the
  stub that mints such tokens.
- `authkit/issuertest` serves `GET /requests`, the list `Requests()`
  returns as a JSON array, and `DELETE /requests`, which is
  `ResetRequests`, mirroring `authz/stub`, so a test in another process
  can prove a service dialled the issuer zero times during its data-plane
  requests (Lux spec 001's third invariant, spec 015). The two reads are
  not themselves recorded, and an empty record is `[]`, never `null`.
- `authz/stub` has the second kind of outage beside a status: `FailBody`
  makes every answer a 200 whose body is no answer, `BodyMalformed` (not
  JSON) or `BodyNoAllow` (parses, no `allow` field), and `PUT /fail` takes
  `{"body": "malformed"}` or `{"body": "no-allow"}` beside `{"status":
  <int>}`; `{"status": 0}` and `Resume` clear either. `authz.Client`
  treats both as `*Unavailable`, which the stub's test proves (Lux spec
  006's forms of unavailability).
- `authz/conformance`, the test every authorizer passes, which
  `infrastructure/open-cores.md` and Lux spec 006 said the package carries
  and it did not: `conformance.Run(t, url, token)` proves the probe id is
  denied for every subject, the anonymous one included, and every action;
  a wrong bearer and no bearer are refused; a well-formed request answers
  a 200 with `allow` a boolean; `ttl` when present is a positive integer,
  `limits` an object, `filter` owners (`[]string`) and labels
  (`map[string]string`) and nothing else; and a deny carries a reason. A
  core names its vocabulary with `WithActions` and its subjects with
  `WithSubjects`. `authz/stub` passes it, and the package's own test
  shows an endpoint that allows the probe, or bends any one field, fails
  it with a message naming the request.
- `ratelimit.Buckets.AllowN(key, n)`, a charge of n tokens at once or none,
  `Retry` the wait until all n are available, and
  `ratelimit.Buckets.Adjust(key, delta)`, which settles a reservation: a
  positive delta refunds up to the burst and a negative one debits past
  zero into a deficit the refill covers before the next `Allow`. Lux spec
  007's rate windows reserve an estimate, settle to the measured count,
  and refund whole on a later refusal; until now `Allow` took exactly one
  token and nothing gave any back.

### Changed

- `ratelimit.Config.PerMinute` of zero is no longer a disabled limiter: it
  is the mode with no default bucket, where a key is unlimited until
  `SetRate` gives it a rate and limited to that rate after (Lux spec 007,
  whose rates arrive per Key). A negative `PerMinute` and a nil `*Buckets`
  still disable everything, and every positive `PerMinute` behaves as
  before. A caller that passed zero to turn the limiter off and never
  called `SetRate` sees no change; one that did call `SetRate` now limits
  that key, and passes a negative value to keep the old behaviour.
  `Allowance.Remaining` reads zero, not a negative figure, in a deficit.

### Fixed

- `authz.Policy` allows the `Create` action on an object that does not
  exist whether or not the request names an id. The row required an id,
  while `authz.Resource` and `infrastructure/open-cores.md`'s envelope say
  a create carries none; an id, when present, names the object the caller
  chose. A name that resolves to another subject's object is still
  `not_owner` under the create action, and the anonymous subject still
  creates nothing.
- `authkit/issuertest`: the doc comments of `WithDefaultAudience` and
  `WithServiceClient` were attached to the wrong function.
- `llmdialect/lux`: a request carrying `server_tools` or `web_search`
  reported both as loss although the decoder reads them, so a caller saw a
  spurious loss header on an answer that lost nothing. Both are named
  among the request keys, and the test holds every field `Request`
  declares to a named key so the two cannot drift again.

## v0.65.0 - 2026-09-13

### Added

- `authz`, the one authorizer contract the open cores share
  (latere-ai/specs `decisions/2026-09-13-one-platform-open-cores.md`, C3
  and C4; Origo spec 028): the envelope `Request{subject, issuer, sub,
  claims, action, resource, request}` and `Decision{allow, reason, ttl,
  limits, filter}`; `Client`, which caches an allow for its `ttl` (default
  60 s, cap 600 s) and a deny for 5 s, never caches an unavailable
  answer, retries once when the connection failed before a response line
  and on nothing else, times out at 5 s, and fails closed on every other
  outcome; `Ask` for an action whose answer shape is the core's own;
  `ProbeID` and `Check`, the reserved id every authorizer denies;
  `Subject` and `SplitSubject`, the `<iss>|<sub>` rendering; and `Policy`,
  the owner policy's frame a core applies when no authorizer is
  configured. `authz/stub` is the stub authorizer the cores' test tiers
  run, speaking this contract alone, with a rule table, a request record,
  and the two outage modes over HTTP and by method.

## v0.64.0 - 2026-09-13

### Removed

- `authkit.Identity.IsSuperadmin` and `authkit.Identity.Scopes`, and
  `authkit.HasScope` with them (identity id-09, rule R9). Access is by
  role: the platform administrator is the `platform_admin` name in
  `roles`, on every token of that principal, and a service decides with
  its own table over `Identity.Has`. `scp` is OAuth's ceiling on what a
  client may request and no service decides from it; a product whose own
  tokens carry scopes decodes them into its own type with
  `jwt.DecodePayload` after `Validate`, which is what `egress.TokenAuth`
  now does for the workload scope. `authkit/jwt` and `authkit/oidc` no
  longer read `is_superadmin` or `scp`: a token carrying the flag and no
  role yields an Identity on which `Has("platform_admin")` is false.
- `DevConfig.Scopes` and `AUTH_DEV_SCOPES`. `DevConfig.IsSuperadmin` is
  `DevConfig.PlatformAdmin`, and `AUTH_DEV_SUPERADMIN` grants the
  `platform_admin` role rather than setting a flag. `NewBearerToken`'s
  dev identity carries the role the same way.

### Added

- `authkit.Identity.Has(role string) bool`, and the five names as
  constants: `RolePlatformAdmin`, `RoleOwner`, `RoleAdmin`, `RoleMember`
  (the personal-tenant member is a token with no `org_id` and no roles).
- `conformance.RefusesTheFlag`, the sixth row of the id-04 suite: a token
  carrying `is_superadmin: true` and no `platform_admin` role opens no
  admin route, and one carrying the role in `roles` is reported by `Has`.
  `Run` includes it.
- `authkit/issuertest` serves `POST /token`, the `client_credentials`
  grant: a client registered with `WithServiceClient` presents HTTP Basic
  credentials and receives a token addressed to the issuer for the account
  it stands for, `principal_type: service`. `/actor-tokens` then narrows a
  registered client's bearer only to the audiences its row names and
  refuses the rest with `invalid_target`, which is the issuer's registry
  gate (identity rule R3); a person's bearer names no client and is not
  gated by the stub. A stub with no registered client refuses every grant.
  Until now a repository testing an unattended run had to hand-roll the
  endpoint (agents `cmd/toposd/unattended_e2e_test.go` did).

## v0.63.1 - 2026-09-13

### Changed

- `issuertest`: `POST /mint` mints any field its body carries that `Claims`
  does not name as an extra claim, so a consumer's verification table can
  ask for a token with a retired claim and prove its verifier refuses it.

## v0.63.0 - 2026-09-13

### Added

- `oidc.ClientCredentials` and `oidc.ServiceTokenSource`: a service's own
  credential, minted with the client_credentials grant for one audience
  and reused until 30 s before it expires. A service that acts as itself,
  not for a person, holds one source per audience and asks it per call.
- `issuertest.WithRS256`, the explicit form of the default, so a wrapper
  that defaults to ES256 can be asked for RS256.

## v0.62.0 - 2026-09-13

### Added

- `authkit/issuertest`: the family's stub issuer for tests, moved from
  Origo's `test/stubs/issuer`. Discovery, JWKS, `POST /mint` for a token
  with any one claim wrong, `POST /actor-tokens` as the one hop, rotate,
  hang and resume, and a request recorder. RS256 by default, ES256 by
  option.
- `authkit/conformance`: rule R2 as a test a service runs with the
  authenticator it installs in production: its own audience is admitted
  and yields sub, org_id, roles and principal_type; the issuer's audience,
  another service's audience and a token with no subject are refused; and
  nothing but the key set is called while authenticating.

### Removed

- `jwt.TokenInfoClient`, `jwt.CachedTokenInfo` and `jwt.TokenInfoLookup`:
  the clients of the issuer's `GET /tokeninfo`, which the issuer no longer
  serves. Team membership travels in the token as `teams`; read
  `Identity.Teams` and ask the issuer nothing at request time.

## v0.61.0 - 2026-09-13

### Added

- `oidc.MintActorToken` and `(*oidc.Client).ActorToken`: the one way a
  service acts for a person at another service. `ActorToken` posts the
  session token to the issuer's `/actor-tokens` for one audience, asks the
  full lifetime, and reuses the result per session and audience until 30 s
  before it expires. The issuer mints only for an audience the client is
  registered to act at; a refusal reaches the caller with the issuer's
  reason.

### Changed

- `oidc.Config.Audience` no longer defaults to the issuer and `/authorize`
  carries no `audience` parameter unless one is configured. A login token
  is addressed to the issuer alone; a client that set `AUTH_AUDIENCE` to a
  product removes it and reaches that product with `ActorToken`.
- `jwt.NewAuthenticator` takes the validator alone; the second argument
  never had a second value. Callers drop it.

### Removed

- `scopes`: the billing vocabulary, which no service checked.

## v0.60.1 - 2026-09-12

### Fixed

- `hostsandbox`'s own test suite no longer assumes the macOS dependency set,
  so it passes on Linux, where srt also needs bubblewrap and socat. Nothing a
  consumer imports changed.

## v0.60.0 - 2026-09-12

- `drive` shares the workspace HTTP client across mount consumers: attach, materialize, writeback, lease renewal, create/get, and complete paginated lists. Tokens are resolved per request; typed errors preserve writer-holder details.

### Added

- `hostsandbox`, the srt host sandbox extracted from replichai: `StageSpec`,
  `StageHandle`, `StageStatus`, `Capabilities` and the `Sandbox` interface
  any isolation driver satisfies; `New(Config)` for the srt `Driver`, which
  launches a stage detached under `setsid`, records its exit status beside
  the log, and answers `Observe` from that file and from the pid and start
  time in the `pid:<pid>@<start>:<log>` handle, so a reused pid is never
  mistaken for the stage; `Render`, `Profile`, `Settings` and
  `AlwaysDenyRead` for srt's settings file, with the home directory denied,
  the named paths allowed back, TLS termination declared whenever a domain
  is allowed, and no open mode because srt refuses a wildcard;
  `AllowedEnvironment` and `Environment` for what a stage inherits;
  `ShellQuote` and `ShellJoin`; `Preflight`, `Remedies`, `DefaultRemedies`
  and `NotReadyError`, whose remediation names the install commands for the
  platform and whose `Alternative` is the consumer's own text.
  `hostsandbox/hostsandboxtest.Run` is the contract suite every driver of
  the seam is held to.

- `circuitbreaker.Admits` inspects readiness without consuming the half-open probe, and `RetryAfter` reports the remaining cooldown. Pollers and retry headers can use the shared breaker without maintaining duplicate state; protocol-specific rounding remains with the consumer.

- `ratelimit.New` provides per-key token buckets with configurable refill, burst, idle eviction, clock injection, and rate overrides. Admission reports remaining tokens and retry delay. Idle cleanup retains depleted buckets until replenished, preventing expiry from resetting quota; it runs on activity or explicit `Sweep` without a background goroutine.

- `semaphore.New` bounds concurrent work with `Acquire(ctx, wait)`, which returns an idempotent, concurrency-safe release function. Nonpositive waits try once; nonpositive capacity is uncapped. Canceled callers are refused, and `Size`/`Held` expose capacity and occupancy.

- `retry.Policy.Timeout` bounds each attempt independently while the parent context bounds the entire retry loop. Callbacks must honor cancellation; zero preserves the unbounded-attempt default. `s3.WithRetry` applies the bound to request headers and response processing, including listing and error bodies. Successful `GetObject` downloads retain parent cancellation but stop the attempt timer at headers, so large objects remain readable; close the returned reader to release resources. Permanent HTTP refusals remain non-retryable even if reading their error body times out.

- `otel.Start` and `otel.StartScoped` open child spans on the configured provider and return an end function that records an optional error. `otel.SetAttributes` adds attributes to the current span. `StartScoped` preserves a consumer-specific instrumentation scope; attributes use the OpenTelemetry API types, with no SDK setup needed in callers.

- `hostmatch.ValidPattern` accepts `hostmatch.WithSingleLabel()` to opt into exact hosts such as `localhost` and bare service names. Default validation and wildcard rules remain unchanged.

- `metrics.Histogram.Init(labels)` exposes zero-valued series before the first observation, so dashboards can discover a fixed label vocabulary at startup. Repeated initialization preserves counts and sums.

- `circuitbreaker.WithClock` lets callers advance cooldowns without sleeping in tests. Existing constructors keep the wall clock; a nil clock option leaves that default intact.

## v0.59.0 - 2026-09-06

### Added

- `s3.Body.ContentType` is sent as `Content-Type` on `PutObject` and
  `CreateObject` and signed with the request; `s3.Object.ContentType` is
  what `GetObject` and `HeadObject` read back. An empty field sends no
  header, as before, and the store answers its own default. `s3test`
  keeps the type a PUT carried, answers it on GET and HEAD, stores
  `s3test.DefaultContentType` (`application/octet-stream`, as MinIO does)
  for a PUT without one, and adds `ContentType(key)` and
  `PutWithContentType` for a consumer's assertions and seeds.
- `s3.WithContentType` on `PresignPut` binds `Content-Type` into the
  signature the way `Content-Length` is, so a presigned upload is refused
  unless it carries that type. `PresignPut` takes the option variadically;
  every existing call is unchanged.

## v0.58.0 - 2026-09-06

### Added

- `metrics.Counter.Value` and `metrics.Histogram.Count` read a series
  back by label set, so a test asserts on a counter without parsing the
  exposition.
- `health`, the probe surface every service serves on its internal
  listener: `/livez`, `/readyz`, `/version`, and `/metrics` where the
  service has some. `Handler(Options{Ready, Timeout, Metrics, Version,
  Commit, BuildTime, LegacyHealthz})`; `Checks` folds named readiness
  checks and `/readyz` names each failing one in its body, while `/livez`
  and `/version` never carry an error text. `LegacyHealthz` serves
  `/healthz` as an alias of `/livez` for the release in which a manifest
  moves. The decision, and why one `healthz` is wrong under Kubernetes,
  is `docs/health.md`.
- `httpjson.Error`, `httpjson.ErrorEnvelope`, and `httpjson.WriteError`:
  the error envelope every Latere API answers with, rendered as
  `{"error": {"code", "message", "details"}}` through `Write`. `message`
  is the user sentence fixed per code and `details` the developer detail,
  per `docs/writing/registers.md`. Every existing function is unchanged;
  a service that carried its own envelope type decodes into
  `ErrorEnvelope` instead.
- `s3`, a client for the S3 REST API in the standard library, signed with
  Signature Version 4 and checked against the signing documentation's
  published vectors. It carries the primitives Latere services use and
  nothing more: `PutObject` with Content-MD5, `CreateObject` (PUT with
  `If-None-Match: *`, answering `ErrPreconditionFailed` when the key
  exists), `GetObject` with `If-None-Match` answering `ErrNotModified`,
  `HeadObject` answering `ErrNotFound`, `DeleteObject`, `ListObjects` with
  prefix, delimiter, and start-after pagination, and `PresignGet` and
  `PresignPut` with the Content-Length bound into the PUT's signature.
  There is no `If-Match` on PUT: the providers the family runs on do not
  agree on it, and the package documentation says which. A 5xx, a 429, or
  a transport failure is retried under a `retry.Policy`; a 4xx is not.
  `s3/s3test` is an in-process endpoint for a consumer's tests: it
  verifies every signature, digest, and presigned expiry the way a
  provider does, answers 412 to every `If-Match` the way the least
  capable provider does, and injects failures for the retry path. A
  service that carried a cloud SDK for these calls switches to this
  package and drops the SDK.
- `docs/writing/registers.md`, the platform-wide writing rule: every
  sentence is written for one of three readers (user, contributor,
  developer), and an error has one code, one fixed user sentence, and one
  developer detail in a separate field. Every Latere repository's
  `CONTRIBUTING.md` points here.

## v0.57.0 - 2026-09-06

The egress ingest wire format carries the v0.56.0 features, so a control
plane that pushes maps over HTTP can use dynamic credentials and body
substitution. Every existing body decodes exactly as before.

### Added

- `egress.IngestEntry` gains `kind` (`static`, the default when absent, or
  `oauth_client_credentials`), `substitute_body`, and for the oauth kind an
  `oauth` object `{token_url, client_id, client_secret, scope, audience}`
  (`IngestOAuth`). `DecodeIngestBody` and `IngestHandler` turn an oauth
  entry into an `Entry` with its own `OAuthClientCredentials` resolver, so
  the token cache lives with the map and is dropped with it. An unknown
  kind, or an oauth entry missing `token_url`, `client_id`, or
  `client_secret`, rejects the body with a 400 that names the entry and the
  field. `IngestKindStatic` and `IngestKindOAuthClientCredentials` name the
  kinds; `IngestOAuthEntryFor` builds an oauth entry for `Client.PushMap`.

## v0.56.0 - 2026-09-06

### Changed

The module is licensed under Apache-2.0. The root `LICENSE` said MIT while
every source file already carried the `Apache-2.0` SPDX notice that the
gate enforces; the root file now matches the notices.

The changelog rule this file describes now lives in `lateregate`, shared by
every latere.ai repository: `make release` and `make release-notes` call
`go tool lateregate release` and `release-notes`, the pre-push hook refuses
a release tag without a section through `lateregate prepush`, and the
release workflow publishes through `notes-release.yml` in latere-ai/ci.
The two shell scripts under `.github/scripts` are gone.

`egress` gains dynamic credentials, opt-in body substitution, and a stricter
header rule. Every change is additive: a consumer on v0.55.0 upgrades without
edits.

### Added

- `egress.Entry.Resolve`: a secret produced at substitution time instead of
  held in `Secret`. `Map.SubstituteValueContext` runs resolvers and returns
  their error with the value unchanged; the context-free `SubstituteValue`
  skips such entries and leaves their placeholders as they are.
- `egress.OAuthClientCredentials`: the built-in resolver, the RFC 6749
  client_credentials grant from a token URL, client id and secret, and an
  optional scope and audience. It caches the token per entry, refreshes
  `Skew` (default 30 s) ahead of expiry, shares one in-flight mint between
  concurrent callers, serves a still-valid token when a refresh fails, and
  returns `ErrNoValidToken` when nothing valid is cached. `HTTPClient`,
  `Now`, and `MintTimeout` are injectable. The resolved value is the bare
  token: the request already carries the "Bearer " around the placeholder.
- `egress.NewMapStrict`: `NewMap` that also returns the entries it dropped as
  `DroppedEntry` values wrapping `ErrEmptyPlaceholder`, `ErrNoAllowedHosts`,
  or `ErrSecretLineBreak`.
- `egress.SubstituteHTTPRequestContext`: `SubstituteHTTPRequest` for maps
  with resolver entries. Every resolver runs at most once per request, and
  on an error the request is returned exactly as given.
- `egress.Entry.SubstituteBody`: opt-in body substitution by
  `SubstituteHTTPRequestContext`. A body with a known Content-Length of at
  most `DefaultMaxBodyBytes` (64 KiB, or the `WithMaxBodyBytes` limit) and a
  JSON, form, or text Content-Type is rewritten for entries that opted in,
  with Content-Length following. A streaming, chunked, larger, or binary
  body is never read, so SSE and uploads are never buffered.

### Changed

- `egress.NewMap` drops a static secret containing CR or LF, and a resolved
  secret with a line break fails the substitution with `ErrSecretLineBreak`:
  a line break in a header value is a header injection.
- `egress.SubstituteHTTPRequest` and `SubstituteHTTPRequestContext` never
  rewrite Content-Length, Transfer-Encoding, TE, Trailer, Connection,
  Keep-Alive, Upgrade, Proxy-Connection, Proxy-Authorization, or any
  X-Forwarded-* header.
- `egress.Gateway` substitutes through `SubstituteHTTPRequestContext`, so a
  resolver that cannot produce a secret answers 502 instead of forwarding
  the placeholder.

## v0.55.0 - 2026-09-06

`dag` gains the two operations its one consumer was hand-rolling beside it,
and the one-function `registry` package folds into `uniq`.

### Added

- `dag.TopoSort` and `dag.TopoSortFunc`: Kahn topological sort with a
  deterministic tie-break, so the order depends on the input alone. On a
  cycle the result holds the nodes that could still be ordered and the
  error is `dag.ErrCycle`.
- `dag.LongestPath`: the number of nodes on the longest path from a start
  node, memoised, for critical-path scoring.
- `uniq.Merge`: base followed by extra with every key unique, or an error
  wrapping `uniq.ErrDuplicate` that names the repeated key.

### Removed

- `registry`. Replace `registry.MergeUnique(kind, builtins, user, slugOf, mark)`
  with `uniq.Merge(builtins, user, slugOf)`. Apply `mark` to a clone of
  `builtins` before the call and wrap the error with `kind` at the call site.

## v0.54.0 - 2026-09-06

The egress credential-substitution engine is now a shared package, so a
second front door can be built on the same core, and the host allow-list rule
it scopes secrets by is its own package.

### Added

- `egress`: credential substitution at an egress boundary. A workload holds
  an opaque placeholder (`MintPlaceholder`, `IsPlaceholder`); the engine
  (`Map`, `NewMap`, `Map.SubstituteValue`, `Map.HostHasSecret`,
  `SubstituteHTTPRequest`) swaps it for the real secret only toward the hosts
  the credential is scoped to. `Registry` holds one map per principal;
  `IngestHandler` and `DecodeIngestBody` fill it over the control-plane API,
  and `Client` is the matching caller with per-replica fan-out
  (`PushMapAllReplicas`, `PurgeMapAllReplicas`). `RePusher` keeps every
  replica warm from a `PrincipalLister`, `PlaceholderReader`,
  `SecretResolver`, and `MapPusher`. `TokenAuth` verifies the proxy JWT
  against a JWKS with `TokenAuthOptions`: the required `Audience`, an optional
  `Scope` and `Kind`, and `SubjectClaim`, the claim that names the principal
  (default `sub`). `Gateway` is the TLS-terminating CONNECT proxy on top,
  with `Realm` for its 407 challenge, and `CA` mints the per-SNI leaves
  (`GenerateCA(commonName)`, `LoadCA`, `CA.CertPEM`). Every piece below
  `Gateway` works without it.
- `hostmatch`: the one host allow-list rule every egress surface shares.
  `New(patterns, normalize)` compiles exact FQDNs and `*.`-prefixed wildcards
  into a `Matcher`; `ValidPattern` is the grammar.

## v0.53.0 - 2026-09-06

The three auth packages are now one tree under `authkit`, with one
principal type. Update imports, then the handful of renamed symbols below.
Every browser session logs in again once after the relying party deploys.

### Changed

- `jwtauth` is now `authkit/jwt` and `oidc` is now `authkit/oidc`. Replace
  the import paths and the `jwtauth.` qualifier with `jwt.`; no symbol
  changed its name in the move. A local variable named `jwt` shadows the
  package for the rest of its function, so rename it.
- `authkit.Identity` is the one principal. `jwt.Claims` embeds it and adds
  the token envelope (`Iss`, `Aud`, `Exp`); `oidc.User` embeds it and adds
  the profile (`Name`, `Picture`, `DisplayName`, `Raw`). Field reads such
  as `claims.Sub` and `user.OrgID` are unchanged. A composite literal that
  sets those fields compiles as before on Go 1.27.
- `Identity.PrincipalType` is the named type `authkit.PrincipalType`, with
  `PrincipalUser`, `PrincipalService`, `PrincipalAgent`, and `PrincipalDev`.
  `jwt.PrincipalType`, `jwt.PrincipalUser`, and `jwt.PrincipalService` are
  aliases. Comparisons against string literals still compile.
- `Identity` carries JSON tags (`sub`, `org_id`, `roles`, ...). `TokenID`
  and `AuthMethod` are never serialised.
- `oidc.User.OrgRoles` is the embedded `Roles`; `oidc.User.AvatarURL` is
  gone, read `Picture`. The `avatar_url` access-token claim still feeds
  `Picture` when `picture` is absent.
- `oidc.ClaimsMapper.Map` and `Provider.VerifyIDToken` return `oidc.User`;
  `oidc.Identity` is deleted and its `Subject` is `Sub`. A verified ID token
  that maps to no subject is rejected.
- `oidc.SessionCookieName` is `__Host-latere-session-v2`. A session written
  under the previous shape stored roles under another key, so it is not
  read; users sign in once more after deploy.
- `jwt.Validator.Middleware` also stores the principal through
  `authkit.WithIdentity`, so `authkit.IdentityFromContext` works behind it.
- `authkit` imports no other auth package. The two authenticators that
  needed one moved to where they are produced: `authkit.NewJWT` is
  `jwt.NewAuthenticator` (type `jwt.Authenticator`), and
  `authkit.NewSessionAuthenticator` is `oidc.NewSessionAuthenticator`.
  `authkit.TokenInfo`, `TokenInfoClient`, `CachedTokenInfo`,
  `TokenInfoLookup`, and `ErrRevoked` moved to `jwt` unchanged.
- `authkit.FileTokenStore`, `TokenStore`, `DefaultFileTokenStorePath`,
  `DeviceCodeClient`, and `NewDeviceCodeClient` moved to `authkit/cli`, the
  only package in the tree that opens a browser or touches the home
  directory.
- `jwtauth.WriteUnauthorized` is `authkit.WriteUnauthorized`;
  `oidc.SplitScopes` is `authkit.SplitScopes`.
- Error strings from the JWT package start with `authkit/jwt:`; sentinel
  errors are unchanged.

## v0.52.0 - 2026-09-06

### Changed

- `llmdialect/anthropic`: the backend encodes structured output as
  `output_config.format`; the top-level `output_format` member is retired
  API-wide and no longer emitted. The frontend decodes both spellings, and
  `output_config` is a known request key rather than a loss.

### Added

- `llmdialect/anthropic.BackendOptions.DropSampling`: omit `temperature`,
  `top_p`, and `top_k` from the body and record each one the caller set in
  the loss report. Set it for models that reject sampling parameters with a
  400 (Claude Opus 4.7 and later, Claude Sonnet 5, Claude Fable 5); the
  codec carries no model table, the gateway decides per model.
- `llmdialect/ir.LossTopP`, the loss field for a dropped `top_p`.
- `luxsdk.Effort`, the reasoning effort type, alongside the effort constants
  it already re-exported.

## v0.51.0 - 2026-09-05

### Changed

- Every outbound HTTP client the module builds carries the otel transport:
  `authkit.NewTokenInfoClient`, `jwtauth`'s JWKS fetch, `luxsdk`'s default
  client, the `oidc` token exchange, discovery and userinfo calls, and the
  `otel` telemetry relay. A downstream span now joins the caller's trace
  instead of opening a new one. Nothing changes for a caller that supplied
  its own client.
- `oidc` and `authkit` log through the `*Context` slog variants on the
  request path, so the otelslog bridge stamps trace and span ids on the
  records.

### Fixed

- `llmdialect/anthropic`: the backend now carries
  `usage.output_tokens_details.thinking_tokens` into `ir.Usage.ReasoningTokens`.
  A Responses-dialect caller (codex) driving an Anthropic model through the
  compat surface saw `reasoning_tokens: 0` on every call even when the model
  thought, and could not tell an ignored effort from an applied one. Streaming
  and non-streaming responses both pick it up; `output_tokens` is unchanged
  (thinking was always included in it).
- `relpath.Contains`: resolve symlinks before parent traversal (`link/..`),
  preventing paths from being accepted under a different directory than the
  one the filesystem actually accesses.

- `pubsub`: concurrent publishers preserve sequence order in replay and live
  delivery, so reconnecting consumers do not skip events. `LatestSeq` no
  longer advances before the event is available.

- `circuitbreaker`: a half-open probe stays exclusive until it reports a
  result, even when the cooldown elapses while the probe is still running.

- `dircp.CopyFile`: copying onto the source, a hard link, or a symlink to it
  returns an error without destroying the source contents.

- `dircp`: the Go fallback creates the destination directory, including for
  empty sources, and reports invalid source or destination roots as errors.

- `relpath`: containment checks accept children of `.` and filesystem roots,
  and reject unresolved symlinks instead of treating them as missing paths.

- `cache`: a `SetPermanent` insert no longer lets an expired TTL entry take a
  `MaxSize` slot and evict a live key.

## v0.50.0 - 2026-09-01

### Changed

- `oidc` is the one OIDC relying party. `oidclogin` moved in as
  `Provider`, `ProviderConfig`, `NewProvider`, `Identity`, `ClaimsMapper`,
  and the `LatereMapper`, `KeycloakMapper`, `GoogleMapper`, and
  `CognitoMapper` mappers. `ProviderConfig.Provider` is now `Kind`.
  `Provider.AuthCodeURL` takes extra `oauth2.AuthCodeOption`s after the
  verifier. The Latere `Client` is built on a `Provider`, and
  `HandleCallback` now verifies the ID token the exchange returns against
  the auth service's JWKS and rejects a nonce that does not match the
  login. Replace `oidclogin.New` with `oidc.NewProvider`.

### Removed

- `oidclogin`. Import `oidc`.

## v0.49.0 - 2026-09-01

The first release note since v0.7.4. That tag held three packages: `md`,
`oidc`, and `otel`. This one holds 39. Forty-one tags in between were cut
without notes, so this section covers the whole range.

### Added

Authentication and identity:

- `authkit`: one `Identity` and one `Authenticator` interface for every
  service, with JWT, session-cookie, static-token, dev-bypass, and
  device-code authenticators, CSRF issue and validate, a `TokenStore`
  with a file implementation, and a cached token-info client.
- `jwtauth`: JWKS-backed RS256 validation with a key cache that serves
  stale keys on fetch failure, refreshes on an unknown `kid`, checks
  `nbf`, and never holds its lock across the network. `ParseUnverified`
  and `DecodePayload` for claims that arrived over a trusted channel.
- `bearer`: `Authorization: Bearer` extraction with the case-insensitive
  scheme RFC 7235 requires, and a constant-time `Equal`.
- `scopes`: the typed registry of every OAuth/RBAC scope the auth service
  issues.
- `oidclogin`: a provider-agnostic OIDC relying party with claim mappers
  for Latere, Keycloak, Google, and Cognito.

LLM plumbing:

- `llmdialect`: translation between Anthropic Messages, OpenAI Chat
  Completions, OpenAI Responses, and the Lux native dialect through a
  neutral intermediate representation, with an explicit loss report, SSE
  framing, a stream pump, logprobs across the boundary, provider-executed
  tools and web search, gateway-reported cost, and a token estimator.
  Stdlib only, and gated to stay that way.
- `luxsdk`: the first-party Go client for the Lux gateway: generate,
  stream, count tokens, cost tags, provider-direct mode, and
  `LUX_BASE_URL` / `LUX_API_KEY` resolution.
- `llmjson`: repairs the two encoding mistakes a model makes when asked
  for JSON, a markdown fence and raw control characters in strings.

Service building blocks:

- `audit`: the cross-product audit envelope with stdout and OTLP emitters
  and credential redaction over text and JSON.
- `email`: transactional mail over Mailgun, SMTP, or a log-only fallback,
  refusing header injection.
- `pgxmigrate`: embedded golang-migrate `Up` that closes its pool and
  retries a transient database open so a rolling deploy cannot crash boot.
- `httpjson`: strict request decoding and a response writer that marshals
  before it commits the status line.
- `metrics`: a Prometheus text-exposition registry with no client
  dependency.
- `batch`: a non-blocking batching pump with drain on shutdown.
- `pubsub`: in-process fanout with a bounded replay log.
- `routine`: periodic callbacks keyed by UUID with an injectable clock.
- `watcher`: a wake-or-tick event loop with a settle delay.
- `cache`: a TTL cache with an LRU cap over every entry and an
  injectable clock.
- `circuitbreaker`: a lock-free three-state breaker and a backoff breaker.
- `retry`: bounded exponential backoff with jitter, `Do`, `Stop`, and an
  exported attempt budget.
- `wait`: cancellable `Sleep`, `Every`, and `Until`; `wait/waittest`
  polls a condition in a test.
- `envutil`: typed environment reads with defaults.
- `statemachine`, `dag`, `tree`, `pagination`, `registry`: the transition
  guard, topological sort, tree rendering, cursor pagination, and
  slug-keyed catalog merge extracted from wallfacer.
- `trackedwg`, `syncmap`: a wait group that names what is outstanding,
  and a typed `sync.Map` with `LoadOrStore`.

Files, text, and processes:

- `atomicfile`: write-then-rename, with `WriteSync` fsyncing the file and
  its directory.
- `relpath`: traversal-safe relative paths and symlink-aware containment.
- `sanitize`: rune-budget and byte-budget truncation that never splits a
  rune, slug generation, and slug validation.
- `uniq`: order-preserving deduplication.
- `ndjson`: NDJSON read and append.
- `cmdexec`, `gitutil`: a subprocess builder with transactional rollback,
  and the git CLI behind typed results.
- `dircp`: recursive directory copy with a native fast path.
- `errwriter`: a console writer that remembers its first error.

### Changed

- `oidc`: public secret-less clients, the RFC 8628 device-code flow,
  configurable scopes and audience, `SessionFromRequest` with proactive
  refresh, a shared `/me` assembly (`BuildMe`, `Initials`,
  `SwitchOrgRedirect`), org listing and switching, `HandleLogoutNotify`,
  `GetSessionByName` for cookie cutovers, scopes read from the `scp`
  claim, `LoadConfigWithPrefix` for env-var migrations, and
  `AUTH_INSECURE_COOKIES` for local development against a remote issuer.
  Cookie helpers fail closed without a configured key.
- `otel`: one-call `Bootstrap` with `RunServer`, an instrumented client,
  a configurable sampler, stderr plus OTLP log tee with trace context
  stamped on local logs, `http.route` from the ServeMux pattern, handler
  panics recorded on the server span, the committed HTTP status, the
  OTel resource environment contract, `OTEL_SDK_DISABLED`, and a browser
  telemetry relay bounded by a per-process byte budget. OTel train
  v1.44.0.
- `md`: frontmatter fences are line-anchored, so an interior `---` no
  longer truncates the document, and indented frontmatter is preserved.
- `circuitbreaker.BackoffBreaker` takes its schedule from `retry.Policy`.
- `cache.WithMaxSize` bounds TTL entries as well as permanent ones.
- Go 1.27.

### Removed

- `set`, `tail`, `uuidutil`, `keyedmu`, `slugutil`, `sortedkeys`,
  `lazyval`, `cache.Lazy`, `registry.ContainsSlug`. Each was a line or
  two over the standard library or had one importer. Replacements:
  `map[T]struct{}`, a slice expression, `uuid.Validate`,
  `syncmap.Map.LoadOrStore`, `sanitize.IsSlug`,
  `slices.Sorted(maps.Keys(m))`, `sync.OnceValue`,
  `slices.ContainsFunc`.
- `authkit.LoadConfigWithPrefix` moved to `oidc.LoadConfigWithPrefix`.
- `authkit.CSRFIssue` and `oidc.GenerateState` no longer return an error;
  `crypto/rand` cannot fail since Go 1.24.
- `authkit`'s agent exchange client and the delegation claim vocabulary
  and strict tier in `jwtauth`.
- `scopes`: the Lux `llm.*` entries and the sandbox vocabulary; each
  product now owns its own.
- `oidc.Config.LegacyCookieNames`; use `GetSessionByName` during a
  cutover.
- The internal spec tree; this module is public and carries code only.

### Fixed

- `circuitbreaker`: the backoff delay wrapped below `MaxDelay` after
  enough failures.
- `httpjson.Write` answered 200 with an empty body when encoding failed.
- `sanitize.Truncate` panicked on a negative budget.
- `oidc`: open-redirect bypass through a backslash in `return_to`;
  `SwitchOrgRedirect` query escaping; user name and picture lost across
  token refresh.
- `otel`: OTLP log endpoint base paths and https endpoints were
  mishandled; oversized relay payloads are rejected; the log exporter is
  shut down when resource construction fails.
- `audit.RedactJSON`: large integers survive a round trip; quoted,
  plural-key, and authorization-header credentials are redacted.
- `jwtauth`: a non-2xx JWKS response is a fetch failure, not an empty key
  set.
- `bearer` parsing in `authkit` and `jwtauth` was case-sensitive.
