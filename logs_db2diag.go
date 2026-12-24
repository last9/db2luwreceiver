// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"go.opentelemetry.io/collector/extension/experimental/storage"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
)

const db2diagCheckpointKey = "db2diag_last_timestamp"

// db2diagCheckpoint mirrors ibmireceiver's history_log checkpoint
// shape: the last seen TIMESTAMP, plus every row identity already
// emitted AT that exact timestamp, since a fresh in-memory dedup set
// can't by itself remember what a prior poll (or a restart) already
// emitted at the same boundary timestamp. No duplicate timestamps
// were observed live against this instance (PD_GET_LOG_MSGS'
// TIMESTAMP carries microsecond precision), but nothing in Db2's docs
// guarantees uniqueness at scale, so the defensive identity-dedup
// logic is kept rather than assumed unnecessary.
type db2diagCheckpoint struct {
	Timestamp       time.Time `json:"timestamp"`
	SeenAtTimestamp []string  `json:"seen_at_timestamp"`
}

// queryDB2DiagSince: PD_GET_LOG_MSGS(TIMESTAMP, TIMEZONE) reads
// db2diag.log content over the same SQL connection — no filesystem
// access needed (confirmed live, no special grant required on a
// stock instance). TIMEZONE=0 was confirmed live to mean "no
// timezone offset applied", returning TIMESTAMP values that matched
// wall-clock time on the test container.
const queryDB2DiagSince = `SELECT TIMESTAMP, PID, TID, MSGNUM, COMPONENT, FUNCTION, MSGTYPE, MSGSEVERITY, CAST(MSG AS VARCHAR(4000))
FROM TABLE(SYSPROC.PD_GET_LOG_MSGS(?, 0)) AS T ORDER BY TIMESTAMP`

// pollDB2Diag fetches every db2diag.log row at or after the saved
// checkpoint timestamp, drops rows the checkpoint already covers, and
// returns the new checkpoint. The first poll ever starts from now
// minus initialLookback, not from the dawn of time.
func pollDB2Diag(ctx context.Context, db *sql.DB, hostname, database string, store storage.Client, initialLookback time.Duration) (plog.Logs, db2diagCheckpoint, error) {
	cp, err := loadDB2DiagCheckpoint(ctx, store, initialLookback)
	if err != nil {
		return plog.Logs{}, db2diagCheckpoint{}, fmt.Errorf("load db2diag checkpoint: %w", err)
	}
	lastTS := cp.Timestamp
	alreadySeen := make(map[string]bool, len(cp.SeenAtTimestamp))
	for _, id := range cp.SeenAtTimestamp {
		alreadySeen[id] = true
	}

	rows, err := db.QueryContext(ctx, queryDB2DiagSince, lastTS)
	if err != nil {
		return plog.Logs{}, db2diagCheckpoint{}, fmt.Errorf("query db2diag: %w", err)
	}
	defer rows.Close()

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	setResourceAttrs(rl.Resource(), hostname, database)
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("github.com/last9/db2luwreceiver")

	newCP := db2diagCheckpoint{Timestamp: lastTS, SeenAtTimestamp: cp.SeenAtTimestamp}
	for rows.Next() {
		var ts time.Time
		var pid, tid int64
		var msgNum int64
		var component, function, msgType, msgSeverity, msg string
		if err := rows.Scan(&ts, &pid, &tid, &msgNum, &component, &function, &msgType, &msgSeverity, &msg); err != nil {
			return plog.Logs{}, db2diagCheckpoint{}, fmt.Errorf("scan db2diag row: %w", err)
		}

		identity := fmt.Sprintf("%d|%d|%d", pid, tid, msgNum)
		if ts.Equal(lastTS) && alreadySeen[identity] {
			continue
		}

		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
		lr.Body().SetStr(msg)
		lr.SetSeverityNumber(db2SeverityToOTel(msgSeverity))
		lr.Attributes().PutInt("db2.pid", pid)
		lr.Attributes().PutInt("db2.tid", tid)
		lr.Attributes().PutStr("db2.component", component)
		lr.Attributes().PutStr("db2.function", function)
		lr.Attributes().PutStr("db2.msg_type", msgType)
		lr.Attributes().PutStr("db2.msg_severity", msgSeverity)

		if ts.After(newCP.Timestamp) {
			newCP.Timestamp = ts
			newCP.SeenAtTimestamp = nil
		}
		if ts.Equal(newCP.Timestamp) {
			newCP.SeenAtTimestamp = append(newCP.SeenAtTimestamp, identity)
		}
	}
	if err := rows.Err(); err != nil {
		return plog.Logs{}, db2diagCheckpoint{}, fmt.Errorf("iterate db2diag rows: %w", err)
	}

	return ld, newCP, nil
}

// db2SeverityToOTel maps PD_GET_LOG_MSGS' MSGSEVERITY (C/I/W/E/S,
// confirmed live: "I" and "W" rows seen against the test container;
// Db2's own documented scale also includes C=critical, E=error,
// S=severe) to an OTel severity number.
func db2SeverityToOTel(sev string) plog.SeverityNumber {
	switch sev {
	case "C", "S":
		return plog.SeverityNumberFatal
	case "E":
		return plog.SeverityNumberError
	case "W":
		return plog.SeverityNumberWarn
	case "I":
		return plog.SeverityNumberInfo
	default:
		return plog.SeverityNumberUnspecified
	}
}

func loadDB2DiagCheckpoint(ctx context.Context, store storage.Client, initialLookback time.Duration) (db2diagCheckpoint, error) {
	b, err := store.Get(ctx, db2diagCheckpointKey)
	if err != nil {
		return db2diagCheckpoint{}, err
	}
	if len(b) == 0 {
		return db2diagCheckpoint{Timestamp: time.Now().Add(-initialLookback)}, nil
	}
	var cp db2diagCheckpoint
	if err := json.Unmarshal(b, &cp); err != nil {
		return db2diagCheckpoint{}, fmt.Errorf("unmarshal db2diag checkpoint: %w", err)
	}
	return cp, nil
}

func saveDB2DiagCheckpoint(ctx context.Context, store storage.Client, cp db2diagCheckpoint) error {
	b, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("marshal db2diag checkpoint: %w", err)
	}
	return store.Set(ctx, db2diagCheckpointKey, b)
}
