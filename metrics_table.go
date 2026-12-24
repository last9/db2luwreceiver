// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// queryTableActivity: per-table scan/read/modify counters. Verified
// live; cardinality is bounded by actual table count, not per-query
// executions (confirmed: MON_GET_TABLE returns one row per table that
// has seen activity since the monitor switch was turned on, not one
// row per access).
const queryTableActivity = `SELECT
  TABSCHEMA, TABNAME,
  TABLE_SCANS, ROWS_READ, ROWS_INSERTED, ROWS_UPDATED, ROWS_DELETED, OVERFLOW_ACCESSES
FROM TABLE(MON_GET_TABLE(NULL,NULL,-2)) AS T`

// queryTableSize: row count and page count come from SYSCAT.TABLES,
// not MON_GET_TABLE (which has no size/cardinality columns). Both
// CARD and NPAGES are -1 until RUNSTATS has run on that table
// (confirmed live: SYSIBM's own catalog tables show -1; a freshly
// RUNSTATS'd user table shows real values) — treated as "not yet
// collected" below, not emitted as a negative gauge.
const queryTableSize = `SELECT TABSCHEMA, TABNAME, CARD, NPAGES FROM SYSCAT.TABLES`

// queryTableByteSize matches Datadog's own ibm_db2.table.size exactly
// (confirmed against its queries.py source): data+column pages at the
// table's own tablespace page size, index pages at the index
// tablespace's page size, long/LOB/XDA pages at the long tablespace's
// page size, summed, NULL (skipped here) if any contributing page
// size can't be resolved. Restricted to TAB_TYPE='USER_TABLE' so
// system catalog tables (which dominate a fresh instance and have no
// useful size signal for an operator) aren't emitted.
const queryTableByteSize = `WITH spaces AS (
  SELECT TBSP_ID, TBSP_PAGE_SIZE FROM TABLE(SYSPROC.MON_GET_TABLESPACE(NULL,-1)) AS T
)
SELECT
  m.TABSCHEMA, m.TABNAME,
  CASE WHEN COUNT(*) = COUNT(CASE WHEN d.TBSP_PAGE_SIZE IS NOT NULL THEN 1 END)
  THEN SUM(
    (m.DATA_OBJECT_L_PAGES + COALESCE(m.COL_OBJECT_L_PAGES,0)) * d.TBSP_PAGE_SIZE +
    COALESCE(m.INDEX_OBJECT_L_PAGES,0) * COALESCE(i.TBSP_PAGE_SIZE, d.TBSP_PAGE_SIZE) +
    (COALESCE(m.LONG_OBJECT_L_PAGES,0) + COALESCE(m.LOB_OBJECT_L_PAGES,0) + COALESCE(m.XDA_OBJECT_L_PAGES,0)) * COALESCE(l.TBSP_PAGE_SIZE, d.TBSP_PAGE_SIZE)
  ) END AS SIZE_BYTES
FROM TABLE(SYSPROC.MON_GET_TABLE(NULL,NULL,-1)) AS m
JOIN SYSCAT.TABLES c ON c.TABSCHEMA = m.TABSCHEMA AND c.TABNAME = m.TABNAME
LEFT JOIN spaces d ON d.TBSP_ID = m.TBSP_ID
LEFT JOIN spaces i ON i.TBSP_ID = NULLIF(m.INDEX_TBSP_ID,-1)
LEFT JOIN spaces l ON l.TBSP_ID = NULLIF(m.LONG_TBSP_ID,-1)
WHERE m.TAB_TYPE = 'USER_TABLE'
GROUP BY m.TABSCHEMA, m.TABNAME`

func scrapeTableMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	rows, err := db.QueryContext(ctx, queryTableActivity)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var schema, name string
		var scans, rowsRead, inserted, updated, deleted, overflow int64
		if err := rows.Scan(&schema, &name, &scans, &rowsRead, &inserted, &updated, &deleted, &overflow); err != nil {
			return err
		}
		attrs := map[string]string{"table.schema": schema, "table.name": name}
		addCounter(sm, "db2.table.scans", "1", ts, float64(scans), hostname, database, attrs)
		addCounter(sm, "db2.table.rows_read", "1", ts, float64(rowsRead), hostname, database, attrs)
		addCounter(sm, "db2.table.rows_inserted", "1", ts, float64(inserted), hostname, database, attrs)
		addCounter(sm, "db2.table.rows_updated", "1", ts, float64(updated), hostname, database, attrs)
		addCounter(sm, "db2.table.rows_deleted", "1", ts, float64(deleted), hostname, database, attrs)
		addCounter(sm, "db2.table.overflow_accesses", "1", ts, float64(overflow), hostname, database, attrs)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	sizeRows, err := db.QueryContext(ctx, queryTableSize)
	if err != nil {
		return err
	}
	defer sizeRows.Close()

	for sizeRows.Next() {
		var schema, name string
		var card, npages int64
		if err := sizeRows.Scan(&schema, &name, &card, &npages); err != nil {
			return err
		}
		if card < 0 && npages < 0 {
			continue
		}
		attrs := map[string]string{"table.schema": schema, "table.name": name}
		if card >= 0 {
			addGauge(sm, "db2.table.row_count", "1", ts, float64(card), hostname, database, attrs)
		}
		if npages >= 0 {
			addGauge(sm, "db2.table.page_count", "1", ts, float64(npages), hostname, database, attrs)
		}
	}
	if err := sizeRows.Err(); err != nil {
		return err
	}

	byteRows, err := db.QueryContext(ctx, queryTableByteSize)
	if err != nil {
		return err
	}
	defer byteRows.Close()

	for byteRows.Next() {
		var schema, name string
		var sizeBytes sql.NullInt64
		if err := byteRows.Scan(&schema, &name, &sizeBytes); err != nil {
			return err
		}
		if !sizeBytes.Valid {
			continue
		}
		attrs := map[string]string{"table.schema": schema, "table.name": name}
		addGauge(sm, "db2.table.size", "byte", ts, float64(sizeBytes.Int64), hostname, database, attrs)
	}
	return byteRows.Err()
}
