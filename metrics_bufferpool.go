// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// queryBufferpool: per-bufferpool logical/physical read counts, data
// and index page reads, plus the GBP (Group Buffer Pool) columns —
// pureScale-only shared-cache read counters. Datadog's own check
// (confirmed by reading its queries.py/metrics.py source) reads these
// GBP columns off this exact same MON_GET_BUFFERPOOL call rather than
// a separate "group" query, and only emits the group.*.hit_percent
// gauges when the corresponding GBP logical-read count is nonzero —
// matched below. Columns verified live against Db2 12.1 Community
// Edition (5 default bufferpools: IBMDEFAULTBP, IBMSYSTEMBP4K/8K/
// 16K/32K); GBP columns are present but always 0 here since this is
// a single-node, non-pureScale instance.
const queryBufferpool = `SELECT
  BP_NAME,
  POOL_DATA_L_READS, POOL_DATA_P_READS,
  POOL_INDEX_L_READS, POOL_INDEX_P_READS,
  POOL_XDA_L_READS, POOL_XDA_P_READS,
  POOL_COL_L_READS, POOL_COL_P_READS,
  POOL_DATA_GBP_L_READS, POOL_DATA_GBP_P_READS,
  POOL_INDEX_GBP_L_READS, POOL_INDEX_GBP_P_READS,
  POOL_XDA_GBP_L_READS, POOL_XDA_GBP_P_READS,
  POOL_COL_GBP_L_READS, POOL_COL_GBP_P_READS
FROM TABLE(MON_GET_BUFFERPOOL(NULL,-2)) AS T`

func scrapeBufferpoolMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	rows, err := db.QueryContext(ctx, queryBufferpool)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var name string
		var dataL, dataP, idxL, idxP, xdaL, xdaP, colL, colP int64
		var gbpDataL, gbpDataP, gbpIdxL, gbpIdxP, gbpXdaL, gbpXdaP, gbpColL, gbpColP int64
		if err := rows.Scan(
			&name,
			&dataL, &dataP, &idxL, &idxP, &xdaL, &xdaP, &colL, &colP,
			&gbpDataL, &gbpDataP, &gbpIdxL, &gbpIdxP, &gbpXdaL, &gbpXdaP, &gbpColL, &gbpColP,
		); err != nil {
			return err
		}

		attrs := map[string]string{"bufferpool.name": name}
		emit := func(kind string, l, p int64) {
			a := map[string]string{"bufferpool.name": name, "bufferpool.page_type": kind}
			addCounter(sm, "db2.bufferpool.logical_reads", "1", ts, float64(l), hostname, database, a)
			addCounter(sm, "db2.bufferpool.physical_reads", "1", ts, float64(p), hostname, database, a)
			if l > 0 {
				addGauge(sm, "db2.bufferpool.hit_ratio", "percent", ts, (1-float64(p)/float64(l))*100, hostname, database, a)
			}
		}
		emit("data", dataL, dataP)
		emit("index", idxL, idxP)
		emit("xda", xdaL, xdaP)
		emit("column", colL, colP)

		totalL := dataL + idxL + xdaL + colL
		totalP := dataP + idxP + xdaP + colP
		addCounter(sm, "db2.bufferpool.logical_reads.total", "1", ts, float64(totalL), hostname, database, attrs)
		addCounter(sm, "db2.bufferpool.physical_reads.total", "1", ts, float64(totalP), hostname, database, attrs)
		if totalL > 0 {
			addGauge(sm, "db2.bufferpool.hit_ratio.overall", "percent", ts, (1-float64(totalP)/float64(totalL))*100, hostname, database, attrs)
		}

		// Group (pureScale shared-cache) hit ratios: only emitted when
		// that page type's GBP logical-read count is nonzero, matching
		// Datadog's own guard — on a non-pureScale instance these never
		// fire, which is correct (there is no group cache to report on).
		emitGroup := func(kind string, l, p int64) {
			if l <= 0 {
				return
			}
			a := map[string]string{"bufferpool.name": name, "bufferpool.page_type": kind}
			addGauge(sm, "db2.bufferpool.group.hit_ratio", "percent", ts, (1-float64(p)/float64(l))*100, hostname, database, a)
		}
		emitGroup("data", gbpDataL, gbpDataP)
		emitGroup("index", gbpIdxL, gbpIdxP)
		emitGroup("xda", gbpXdaL, gbpXdaP)
		emitGroup("column", gbpColL, gbpColP)

		gbpTotalL := gbpDataL + gbpIdxL + gbpXdaL + gbpColL
		gbpTotalP := gbpDataP + gbpIdxP + gbpXdaP + gbpColP
		if gbpTotalL > 0 {
			addGauge(sm, "db2.bufferpool.group.hit_ratio.overall", "percent", ts, (1-float64(gbpTotalP)/float64(gbpTotalL))*100, hostname, database, attrs)
		}
	}
	return rows.Err()
}
