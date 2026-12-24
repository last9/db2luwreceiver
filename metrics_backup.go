// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// queryLastBackup reads LAST_BACKUP straight off MON_GET_DATABASE, a
// native TIMESTAMP column — matching Datadog's own ibm_db2.backup.latest
// exactly (confirmed against its queries.py/metrics.py source: it
// reads MON_GET_DATABASE's last_backup, not SYSIBMADM.DB_HISTORY at
// all). An earlier version of this scraper read DB_HISTORY.START_TIME
// instead; LAST_BACKUP is simpler (a real TIMESTAMP, not a VARCHAR(14)
// string to parse) and is what the metric it mirrors actually uses.
const queryLastBackup = `SELECT LAST_BACKUP FROM TABLE(MON_GET_DATABASE(-2)) AS T`

func scrapeBackupMetrics(ctx context.Context, db *sql.DB, sm pmetric.ScopeMetrics, ts pcommon.Timestamp, hostname, database string) error {
	var backupTime sql.NullTime
	if err := db.QueryRowContext(ctx, queryLastBackup).Scan(&backupTime); err != nil {
		return err
	}
	if !backupTime.Valid {
		// No completed backup yet (fresh instance). Datadog emits -1
		// in this case; this receiver skips the metric instead,
		// matching ibmireceiver's convention of not fabricating a
		// value for absent data — Last9's own alerting should treat
		// "metric absent" as the signal, not a sentinel -1.
		return nil
	}

	addGauge(sm, "db2.backup.latest", "s", ts, time.Since(backupTime.Time).Seconds(), hostname, database, nil)
	return nil
}
