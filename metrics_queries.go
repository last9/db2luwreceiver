// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"
	"encoding/hex"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// queryPkgCacheStmt: per-statement execution counters from the
// package cache. Signature confirmed via IBM's own docs after two
// wrong guesses (1-arg and 2-arg both failed live with "No authorized
// routine" — Db2 reports a missing EXECUTE grant this same way,
// which cost real debugging time until the grant below was added):
// MON_GET_PKG_CACHE_STMT(section_type, executable_id, search_args, member).
// 'D' selects dynamic SQL only (matches Datadog's own default scope);
// static SQL ('S') is not collected here. Requires
// GRANT EXECUTE ON FUNCTION SYSPROC.MON_GET_PKG_CACHE_STMT — confirmed
// live this is the one MON_GET_* function in this receiver that needs
// an explicit grant beyond base CONNECT.
//
// Limited to the top 50 statements by execution count: the package
// cache can hold thousands of distinct statements on a busy
// production system, and unlike every other per-object group in this
// receiver (bounded by real schema object counts), statement count is
// workload-driven and effectively unbounded.
const queryPkgCacheStmt = `SELECT
  EXECUTABLE_ID, NUM_EXECUTIONS, TOTAL_CPU_TIME, TOTAL_ACT_TIME,
  LOCK_WAIT_TIME, LOCK_WAITS, ROWS_READ, ROWS_RETURNED
FROM TABLE(SYSPROC.MON_GET_PKG_CACHE_STMT('D', NULL, NULL, -2)) AS T
ORDER BY NUM_EXECUTIONS DESC
FETCH FIRST 50 ROWS ONLY`

func scrapeQueriesMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	rows, err := db.QueryContext(ctx, queryPkgCacheStmt)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var executableID []byte
		var numExec, cpuTime, actTime, lockWaitTime, lockWaits, rowsRead, rowsReturned int64
		if err := rows.Scan(&executableID, &numExec, &cpuTime, &actTime, &lockWaitTime, &lockWaits, &rowsRead, &rowsReturned); err != nil {
			return err
		}

		// EXECUTABLE_ID is VARCHAR FOR BIT DATA — raw binary, not
		// text (confirmed live: scanning it into a Go string produced
		// unprintable control bytes that corrupted the label value).
		// Hex-encode it so it's a safe, readable attribute; it's
		// still not the statement's own SQL text, which this scraper
		// never selects, and still cardinality-bounded (top-50).
		attrs := map[string]string{"query.executable_id": hex.EncodeToString(executableID)}
		addCounter(sm, "db2.queries.count", "1", ts, float64(numExec), hostname, database, attrs)
		addCounter(sm, "db2.queries.cpu_time", "us", ts, float64(cpuTime), hostname, database, attrs)
		addCounter(sm, "db2.queries.time", "us", ts, float64(actTime), hostname, database, attrs)
		addCounter(sm, "db2.queries.lock_wait_time", "ms", ts, float64(lockWaitTime), hostname, database, attrs)
		addCounter(sm, "db2.queries.lock_waits", "1", ts, float64(lockWaits), hostname, database, attrs)
		addCounter(sm, "db2.queries.rows_read", "1", ts, float64(rowsRead), hostname, database, attrs)
		addCounter(sm, "db2.queries.rows_returned", "1", ts, float64(rowsReturned), hostname, database, attrs)
	}
	return rows.Err()
}
