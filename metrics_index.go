// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"
	"strconv"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// queryIndexActivity: per-index scan counters. IID identifies the
// index within its table (Db2 LUW has no separate index name column
// on MON_GET_INDEX; indexes are only named in SYSCAT.INDEXES).
// Verified live against Db2 12.1 Community Edition.
const queryIndexActivity = `SELECT
  TABSCHEMA, TABNAME, IID,
  INDEX_SCANS, INDEX_ONLY_SCANS, KEY_UPDATES
FROM TABLE(MON_GET_INDEX(NULL,NULL,-2)) AS T`

// queryIndexSize matches Datadog's own ibm_db2.index.size exactly
// (confirmed against its queries.py source): leaf-page count (NLEAF)
// times the index's tablespace page size, summed per index, NULL
// (skipped here) if any contributing row lacks a page-size match or
// has NLEAF < 0 (not yet RUNSTATS'd — confirmed live, same caveat as
// table/row-count elsewhere in this package). Grouped by index
// identity (schema/table/index name), not IID, since RUNSTATS-derived
// NLEAF belongs to the catalog's index identity, while MON_GET_INDEX's
// per-partition rows are summed into one size per index.
const queryIndexSize = `SELECT
  m.TABSCHEMA, m.TABNAME, i.INDSCHEMA, i.INDNAME,
  CASE WHEN COUNT(*) = COUNT(CASE WHEN m.NLEAF >= 0 THEN s.TBSP_PAGE_SIZE END)
       THEN SUM(m.NLEAF * BIGINT(s.TBSP_PAGE_SIZE)) END AS SIZE_BYTES
FROM TABLE(SYSPROC.MON_GET_INDEX(NULL,NULL,-1)) AS m
JOIN SYSCAT.INDEXES i ON i.TABSCHEMA = m.TABSCHEMA AND i.TABNAME = m.TABNAME AND i.IID = m.IID
LEFT JOIN SYSCAT.DATAPARTITIONS p ON p.TABSCHEMA = m.TABSCHEMA AND p.TABNAME = m.TABNAME AND p.DATAPARTITIONID = m.DATA_PARTITION_ID
LEFT JOIN TABLE(SYSPROC.MON_GET_TABLESPACE(NULL,-1)) s ON s.TBSP_ID = COALESCE(NULLIF(p.INDEX_TBSPACEID,-1), p.TBSPACEID, i.TBSPACEID)
GROUP BY m.TABSCHEMA, m.TABNAME, i.INDSCHEMA, i.INDNAME`

func scrapeIndexMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	rows, err := db.QueryContext(ctx, queryIndexActivity)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var schema, name string
		var iid int32
		var scans, onlyScans, keyUpdates int64
		if err := rows.Scan(&schema, &name, &iid, &scans, &onlyScans, &keyUpdates); err != nil {
			return err
		}
		attrs := map[string]string{"table.schema": schema, "table.name": name, "index.id": strconv.Itoa(int(iid))}
		addCounter(sm, "db2.index.scans", "1", ts, float64(scans), hostname, database, attrs)
		addCounter(sm, "db2.index.only_scans", "1", ts, float64(onlyScans), hostname, database, attrs)
		addCounter(sm, "db2.index.key_updates", "1", ts, float64(keyUpdates), hostname, database, attrs)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	sizeRows, err := db.QueryContext(ctx, queryIndexSize)
	if err != nil {
		return err
	}
	defer sizeRows.Close()

	for sizeRows.Next() {
		var schema, name, indSchema, indName string
		var sizeBytes sql.NullInt64
		if err := sizeRows.Scan(&schema, &name, &indSchema, &indName, &sizeBytes); err != nil {
			return err
		}
		if !sizeBytes.Valid {
			continue
		}
		attrs := map[string]string{
			"table.schema": schema, "table.name": name,
			"index.schema": indSchema, "index.name": indName,
		}
		addGauge(sm, "db2.index.size", "byte", ts, float64(sizeBytes.Int64), hostname, database, attrs)
	}
	return sizeRows.Err()
}
