// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// queryTablespace: MON_GET_TABLESPACE has no direct byte or percent
// column (confirmed live: SQL0206N on a first attempt using a guessed
// TBSP_USED_SIZE_KB). Size and utilization are computed here from
// page counts * TBSP_PAGE_SIZE, matching Datadog's own approach.
const queryTablespace = `SELECT
  TBSP_NAME,
  TBSP_USED_PAGES, TBSP_TOTAL_PAGES, TBSP_USABLE_PAGES, TBSP_PAGE_SIZE
FROM TABLE(MON_GET_TABLESPACE(NULL,-2)) AS T`

func scrapeTablespaceMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	rows, err := db.QueryContext(ctx, queryTablespace)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var name string
		var used, total, usable, pageSize int64
		if err := rows.Scan(&name, &used, &total, &usable, &pageSize); err != nil {
			return err
		}

		attrs := map[string]string{"tablespace.name": name}
		addGauge(sm, "db2.tablespace.size", "byte", ts, float64(total*pageSize), hostname, database, attrs)
		addGauge(sm, "db2.tablespace.used", "byte", ts, float64(used*pageSize), hostname, database, attrs)
		addGauge(sm, "db2.tablespace.usable", "byte", ts, float64(usable*pageSize), hostname, database, attrs)
		if usable > 0 {
			addGauge(sm, "db2.tablespace.utilized", "percent", ts, float64(used)/float64(usable)*100, hostname, database, attrs)
		}
	}
	return rows.Err()
}
