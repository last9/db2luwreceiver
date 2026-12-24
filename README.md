# db2luwreceiver

A Last9 OTel receiver for Db2 for Linux, UNIX, and Windows (Db2 LUW). Connects
directly to the database over DRDA with a pure Go driver, collects metrics
and logs over SQL, and sends plain OTLP metrics and logs to Last9. Nothing is
installed on the Db2 LUW host beyond the collector itself.

A separate receiver from [last9/ibmireceiver](https://github.com/last9/ibmireceiver):
Db2 LUW and Db2 for i (the database inside IBM i/AS400) are different
products with different monitoring surfaces — matching Datadog's own split
between its `ibm_db2` and `ibm_i` checks — so there's no shared host-metrics
code path between the two.

## Metrics and logs

See [`deploy/collector/config.example.yaml`](deploy/collector/config.example.yaml)
for the full field list and per-signal comments. In short:

- **Metrics** (all on by default except `queries`): database (connections,
  commits/rollbacks, CPU time, sorts, hash joins, locks), bufferpool,
  tablespace, table, index, backup, and opt-in per-statement query counters.
- **Logs** (both opt-in): db2diag.log content via `SYSPROC.PD_GET_LOG_MSGS`,
  and query plans via `EXPLAIN PLAN FOR` on the package cache's top
  statements by execution count.

Every metric needs only `CONNECT` on the target database. The two opt-in
signals that read `SYSPROC.MON_GET_PKG_CACHE_STMT` (`metrics.queries` and
`logs.query_plans`) need one extra grant:

```sql
GRANT EXECUTE ON FUNCTION SYSPROC.MON_GET_PKG_CACHE_STMT TO USER YOURSVCUSER
```

## Build

```
go build ./...
go vet ./...
```

## Test

`go test ./...` runs `TestLiveScrapers`, which needs a reachable Db2 LUW
instance. Point it at a local instance for development, e.g. Db2 LUW
Community Edition in Docker:

```
docker run -itd --name db2luw-dev --privileged=true \
  -p 50000:50000 -e LICENSE=accept -e DB2INSTANCE=db2inst1 \
  -e DB2INST1_PASSWORD=YourPassword -e DBNAME=TESTDB \
  icr.io/db2_community/db2
```

Then run the tests against it with the matching host/port/credentials set
in `e2e_live_test.go`'s `driver.Config`.

## Collector distribution

`deploy/collector/` builds a standalone OTel Collector binary with this
receiver bundled in, via the
[OpenTelemetry Collector Builder](https://github.com/open-telemetry/opentelemetry-collector/tree/main/cmd/builder) (ocb):

```
go install go.opentelemetry.io/collector/cmd/builder@v0.167.0
builder --config deploy/collector/builder-config.yaml
```

This produces `_build/db2luwreceiver-collector`. See
[`deploy/collector/config.example.yaml`](deploy/collector/config.example.yaml)
for a runnable example config.

Full setup and usage docs: [last9.io/docs/integrations/databases/db2-luw](https://last9.io/docs/integrations/databases/db2-luw).

Tracking: [FDE-410](https://linear.app/last9/issue/FDE-410).
