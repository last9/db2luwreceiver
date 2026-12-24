// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// queryDatabase covers connections, commits/rollbacks, CPU time,
// sorts, hash joins, locks, wait time and row counters in one
// MON_GET_DATABASE(-2) call. Every column name below was verified
// live against Db2 12.1 Community Edition — TOTAL_LOG_AVAILABLE/
// TOTAL_LOG_USED/LOG_READS/LOG_WRITES and TABLE_SCANS do NOT exist
// here despite being reasonable guesses (they live on
// MON_GET_TRANSACTION_LOG and MON_GET_TABLE respectively; see
// metrics_log.go and metrics_table.go).
const queryDatabase = `SELECT
  APPLS_CUR_CONS, APPLS_IN_DB2, TOTAL_CONS, CONNECTIONS_TOP,
  TOTAL_APP_COMMITS, TOTAL_APP_ROLLBACKS,
  TOTAL_CPU_TIME,
  TOTAL_SORTS, SORT_OVERFLOWS,
  TOTAL_HASH_JOINS, HASH_JOIN_OVERFLOWS,
  NUM_LOCKS_HELD, NUM_LOCKS_WAITING, LOCK_WAIT_TIME, LOCK_TIMEOUTS, LOCK_ESCALS, DEADLOCKS, LOCK_LIST_IN_USE,
  TOTAL_WAIT_TIME, TOTAL_RQST_TIME,
  ROWS_READ, ROWS_RETURNED, ROWS_MODIFIED,
  POOL_READ_TIME, POOL_WRITE_TIME
FROM TABLE(MON_GET_DATABASE(-2)) AS T`

func scrapeDatabaseMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	var cons, consInDB2, totalCons, connectionsTop int64
	var commits, rollbacks int64
	var cpuTime int64
	var sorts, sortOverflows int64
	var hashJoins, hashJoinOverflows int64
	var locksHeld, locksWaiting, lockWaitTime, lockTimeouts, lockEscals, deadlocks, lockListInUse int64
	var waitTime, rqstTime int64
	var rowsRead, rowsReturned, rowsModified int64
	var poolReadTime, poolWriteTime int64

	row := db.QueryRowContext(ctx, queryDatabase)
	if err := row.Scan(
		&cons, &consInDB2, &totalCons, &connectionsTop,
		&commits, &rollbacks,
		&cpuTime,
		&sorts, &sortOverflows,
		&hashJoins, &hashJoinOverflows,
		&locksHeld, &locksWaiting, &lockWaitTime, &lockTimeouts, &lockEscals, &deadlocks, &lockListInUse,
		&waitTime, &rqstTime,
		&rowsRead, &rowsReturned, &rowsModified,
		&poolReadTime, &poolWriteTime,
	); err != nil {
		return err
	}

	// application.active/executing match Datadog's own metric names
	// exactly (confirmed against its queries.py/metrics.py source:
	// appls_cur_cons -> application.active, appls_in_db2 ->
	// application.executing, both plain MON_GET_DATABASE gauges, no
	// computation). Renamed from this package's earlier
	// connection.active/connection.in_db2 to match Datadog's naming
	// directly, since the whole point of these names is a side-by-side
	// coverage comparison.
	addGauge(sm, "db2.application.active", "1", ts, float64(cons), hostname, database, nil)
	addGauge(sm, "db2.application.executing", "1", ts, float64(consInDB2), hostname, database, nil)
	addCounter(sm, "db2.connection.total", "1", ts, float64(totalCons), hostname, database, nil)
	addGauge(sm, "db2.connection.max", "1", ts, float64(connectionsTop), hostname, database, nil)

	addCounter(sm, "db2.transaction.commits", "1", ts, float64(commits), hostname, database, nil)
	addCounter(sm, "db2.transaction.rollbacks", "1", ts, float64(rollbacks), hostname, database, nil)

	addCounter(sm, "db2.cpu.time", "us", ts, float64(cpuTime), hostname, database, nil)

	addCounter(sm, "db2.sort.total", "1", ts, float64(sorts), hostname, database, nil)
	addCounter(sm, "db2.sort.overflows", "1", ts, float64(sortOverflows), hostname, database, nil)

	addCounter(sm, "db2.hash_join.total", "1", ts, float64(hashJoins), hostname, database, nil)
	addCounter(sm, "db2.hash_join.overflows", "1", ts, float64(hashJoinOverflows), hostname, database, nil)

	addGauge(sm, "db2.lock.active", "1", ts, float64(locksHeld), hostname, database, nil)
	addGauge(sm, "db2.lock.waiting", "1", ts, float64(locksWaiting), hostname, database, nil)
	addGauge(sm, "db2.lock.wait", "ms", ts, float64(lockWaitTime), hostname, database, nil)
	addCounter(sm, "db2.lock.timeouts", "1", ts, float64(lockTimeouts), hostname, database, nil)
	addCounter(sm, "db2.lock.escalations", "1", ts, float64(lockEscals), hostname, database, nil)
	addCounter(sm, "db2.lock.dead", "1", ts, float64(deadlocks), hostname, database, nil)
	addGauge(sm, "db2.lock.pages", "page", ts, float64(lockListInUse), hostname, database, nil)

	addCounter(sm, "db2.wait.time", "ms", ts, float64(waitTime), hostname, database, nil)
	// request.time matches Datadog's own metric exactly: TOTAL_RQST_TIME
	// off this same MON_GET_DATABASE call, submitted as a monotonic
	// counter in their check too (confirmed against their source).
	addCounter(sm, "db2.request.time", "ms", ts, float64(rqstTime), hostname, database, nil)

	addCounter(sm, "db2.row.reads.total", "1", ts, float64(rowsRead), hostname, database, nil)
	addCounter(sm, "db2.row.returned.total", "1", ts, float64(rowsReturned), hostname, database, nil)
	addCounter(sm, "db2.row.modified.total", "1", ts, float64(rowsModified), hostname, database, nil)

	// io.pool_read_time/write_time: bufferpool I/O wait time, confirmed
	// live to live on MON_GET_DATABASE itself (POOL_READ_TIME/
	// POOL_WRITE_TIME), not a per-bufferpool breakdown — matches
	// Datadog's own instance-wide (not per-pool) scope for this pair.
	addCounter(sm, "db2.io.pool_read_time", "ms", ts, float64(poolReadTime), hostname, database, nil)
	addCounter(sm, "db2.io.pool_write_time", "ms", ts, float64(poolWriteTime), hostname, database, nil)

	return nil
}

// queryTransactionLog covers active-log space and log I/O — a
// separate MON_GET_TRANSACTION_LOG(-2) call; these columns do not
// exist on MON_GET_DATABASE (confirmed live: SQL0206N on first
// attempt reusing the wrong function).
const queryTransactionLog = `SELECT
  TOTAL_LOG_AVAILABLE, TOTAL_LOG_USED,
  LOG_READS, LOG_WRITES,
  LOG_READ_TIME, LOG_WRITE_TIME
FROM TABLE(MON_GET_TRANSACTION_LOG(-2)) AS T`

func scrapeLogMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	var available, used int64
	var reads, writes int64
	var readTime, writeTime int64

	row := db.QueryRowContext(ctx, queryTransactionLog)
	if err := row.Scan(&available, &used, &reads, &writes, &readTime, &writeTime); err != nil {
		return err
	}

	addGauge(sm, "db2.log.available", "byte", ts, float64(available), hostname, database, nil)
	addGauge(sm, "db2.log.used", "byte", ts, float64(used), hostname, database, nil)
	if total := available + used; total > 0 {
		addGauge(sm, "db2.log.utilized", "percent", ts, float64(used)/float64(total)*100, hostname, database, nil)
	}
	addCounter(sm, "db2.log.reads", "1", ts, float64(reads), hostname, database, nil)
	addCounter(sm, "db2.log.writes", "1", ts, float64(writes), hostname, database, nil)
	addCounter(sm, "db2.log.disk_wait_time", "ms", ts, float64(readTime+writeTime), hostname, database, nil)

	return nil
}
