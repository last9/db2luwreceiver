# db2luwreceiver

A Last9 OTel receiver for Db2 for Linux, UNIX, and Windows (Db2 LUW). Connects
directly to the database over DRDA with a pure Go driver, collects metrics
and logs over SQL, and sends plain OTLP metrics and logs to Last9. Nothing is
installed on the Db2 LUW host beyond the collector itself, and the collector
does not need to run on that host either — every signal except
`logs.db2_audit` (see below) works from anywhere with network access to the
database.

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
- **Logs** (all opt-in): db2diag.log content via `SYSPROC.PD_GET_LOG_MSGS`,
  query plans via `EXPLAIN PLAN FOR` on the package cache's top statements by
  execution count, and `db2_audit` — see below.

Every metric needs only `CONNECT` on the target database. The two opt-in
signals that read `SYSPROC.MON_GET_PKG_CACHE_STMT` (`metrics.queries` and
`logs.query_plans`) need one extra grant:

```sql
GRANT EXECUTE ON FUNCTION SYSPROC.MON_GET_PKG_CACHE_STMT TO USER YOURSVCUSER
```

All of the above runs over the SQL connection — the collector can run
anywhere with network access to the database, not necessarily on the Db2 LUW
host.

### `logs.db2_audit` is the one exception

Unlike everything else in this receiver, `logs.db2_audit` has no SQL-callable
API: it shells out to the `db2audit` CLP command to read Db2's native audit
facility, the Db2 LUW analog of IBM i's QAUDJRN-based audit log. This means:

- The collector process **must run on the same host as the Db2 instance**,
  as the Db2 instance owner (or another OS user with `db2audit` execute
  rights) — it cannot read a remote instance's audit log over the network.
- A database-level audit policy must already be applied (the legacy
  instance-level `db2audit configure`/`start` is **not** enough — confirmed
  live it never captures GRANT/REVOKE or an authorization-check failure on a
  database object):
  ```sql
  CREATE AUDIT POLICY L9AUDIT CATEGORIES SECMAINT STATUS BOTH,
    CHECKING STATUS BOTH, AUDIT STATUS BOTH ERROR TYPE NORMAL
  AUDIT DATABASE USING POLICY L9AUDIT
  ```

Every other signal is unaffected by whether `db2_audit` is enabled: leave it
`false` (the default) to run the collector remotely, on infrastructure
separate from the Db2 LUW host.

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
