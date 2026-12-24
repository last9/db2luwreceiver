# db2luwreceiver

A Last9 OTel receiver for Db2 for Linux, UNIX, and Windows (Db2 LUW). Connects
directly to the database over DRDA with a pure Go driver, collects metrics
and logs over SQL, and sends plain OTLP metrics and logs to Last9. Nothing is
installed on the Db2 LUW host beyond the collector itself, and the collector
does not need to run on that host either — every signal except
`logs.db2_audit` (see below) works from anywhere with network access to the
database, including `logs.db2_audit_secmaint` (GRANT/REVOKE tracking), which
is pure SQL despite being part of the same audit-facility feature set.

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
  execution count, `db2_audit_secmaint` (GRANT/REVOKE tracking, pure SQL), and
  `db2_audit` (denied-access detection, same-host only) — see below.

Every metric needs only `CONNECT` on the target database. The two opt-in
signals that read `SYSPROC.MON_GET_PKG_CACHE_STMT` (`metrics.queries` and
`logs.query_plans`) need one extra grant:

```sql
GRANT EXECUTE ON FUNCTION SYSPROC.MON_GET_PKG_CACHE_STMT TO USER YOURSVCUSER
```

All of the above runs over the SQL connection — the collector can run
anywhere with network access to the database, not necessarily on the Db2 LUW
host.

### Db2's audit facility: two independent signals, two different deployment models

Db2 LUW's native audit facility covers several event categories. This
receiver splits them into two independently opt-in signals because they have
genuinely different requirements — one is pure SQL, the other is not:

**`logs.db2_audit_secmaint`** — GRANT/REVOKE and other security-DDL activity.
Reads a `CREATE EVENT MONITOR ... FOR CHANGE HISTORY` target table over a
plain `SELECT`: no archive step, no extract step, no file ever written to the
Db2 server's filesystem. **Works from any host that can reach the database
over SQL**, same as everything else in this receiver. Needs the event
monitor created once, up front (requires SQLADM/DBADM authority — a
deployment-time decision this receiver doesn't make for you):

```sql
CREATE EVENT MONITOR L9DB2AUDITSECMAINT FOR CHANGE HISTORY
  WHERE EVENT IN (DDLSECURITY) WRITE TO TABLE
SET EVENT MONITOR L9DB2AUDITSECMAINT STATE 1
```

**`logs.db2_audit`** — denied-access detection (the CHECKING category) and
general audit events (the AUDIT category). This is the one signal in the
whole receiver with no SQL-only path: a denied authorization check is
written only from inside the Db2 engine's own authorization-check code
straight to db2audit's binary log file, with no table, view, or monitor that
ever sees it (confirmed by inspecting the `db2audit` binary's own symbol
table — `sqlr_audit_checking` lives in the engine's internal library, not a
wrapper we can intercept from SQL). This means:

- The collector process **must run on the same host as the Db2 instance**,
  as the Db2 instance owner (or another OS user with `db2audit` execute
  rights) — it cannot read a remote instance's audit log over the network.
- A database-level audit policy must already be applied (the legacy
  instance-level `db2audit configure`/`start` is **not** enough — confirmed
  live it never captures an authorization-check failure on a database
  object):
  ```sql
  CREATE AUDIT POLICY L9AUDIT CATEGORIES CHECKING STATUS BOTH,
    AUDIT STATUS BOTH ERROR TYPE NORMAL
  AUDIT DATABASE USING POLICY L9AUDIT
  ```

Every other signal — including `db2_audit_secmaint` — is unaffected by
whether `db2_audit` is enabled: leave `db2_audit` `false` (the default) to
run the collector remotely, on infrastructure separate from the Db2 LUW
host, and still get GRANT/REVOKE tracking via `db2_audit_secmaint` alone.

## Build

```
go build ./...
go vet ./...
```

Pure Go, no cgo — cross-compiles cleanly for any `GOOS`/`GOARCH` the OTel
Collector itself supports. Confirmed live: Linux x86_64, Linux ARM64, and
Linux ppc64le (validated end-to-end against a real Db2 LUW instance on IBM
Cloud's ppc64le infrastructure — an architecture Datadog's own Agent does
not officially support at all). Cross-compile example:

```
GOOS=linux GOARCH=arm64 go build ./...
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
