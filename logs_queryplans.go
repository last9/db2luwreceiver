// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"go.opentelemetry.io/collector/extension/experimental/storage"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
)

const queryPlansCheckpointKey = "queryplans_explained_ids"

// queryPlansCheckpoint remembers which EXECUTABLE_IDs already have a
// captured plan, so a statement already explained is never
// re-explained on the next poll. Capped at maxTrackedPlans so a
// long-running collector doesn't grow this list without bound; the
// oldest entries are dropped first (same reasoning as the top-N cap
// on the queries.* metrics scraper: package-cache turnover on a busy
// instance is effectively unbounded).
type queryPlansCheckpoint struct {
	ExplainedIDs []string `json:"explained_ids"`
}

const maxTrackedPlans = 200

// setupExplainTables creates the 17 stock EXPLAIN tables under
// SYSTOOLS via IBM's own one-call installer, if they are not already
// there. SYSINSTALLOBJECTS is NOT idempotent (confirmed live:
// SQL0601N/42710 "already exists" on a second call), so this checks
// SYSCAT.TABLES first rather than calling it unconditionally on every
// collector start. This is the only setup this feature needs: EXPLAIN
// PLAN FOR itself needs no event monitor, no DBM CFG change, and no
// extra grant beyond what every other MON_GET_* query here already
// needs.
const setupExplainTablesSQL = `CALL SYSPROC.SYSINSTALLOBJECTS('EXPLAIN', 'C', CAST(NULL AS VARCHAR(128)), CAST(NULL AS VARCHAR(128)))`

func setupExplainTables(ctx context.Context, db *sql.DB) error {
	var exists int
	row := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM SYSCAT.TABLES WHERE TABSCHEMA='SYSTOOLS' AND TABNAME='EXPLAIN_INSTANCE'`)
	if err := row.Scan(&exists); err != nil {
		return fmt.Errorf("check for existing EXPLAIN tables: %w", err)
	}
	if exists > 0 {
		return nil
	}
	_, err := db.ExecContext(ctx, setupExplainTablesSQL)
	return err
}

// queryTopStatements reuses the same top-N-by-execution-count package
// cache query as the queries.* metrics scraper (same cardinality
// bound, same 'D'/dynamic-only scope), but additionally needs
// STMT_TEXT — the real SQL text, required to run EXPLAIN PLAN FOR —
// which the metrics scraper never selects since it only needs
// counters.
const queryTopStatements = `SELECT EXECUTABLE_ID, STMT_TEXT
FROM TABLE(SYSPROC.MON_GET_PKG_CACHE_STMT('D', NULL, NULL, -2)) AS T
ORDER BY NUM_EXECUTIONS DESC
FETCH FIRST 50 ROWS ONLY`

const explainPlanPrefix = `EXPLAIN PLAN FOR `

// explainOperator mirrors one SYSTOOLS.EXPLAIN_OPERATOR row plus its
// inbound SYSTOOLS.EXPLAIN_STREAM edges, giving the plan tree's shape
// without a second round trip per operator.
type explainOperator struct {
	ID     int64   `json:"id"`
	Type   string  `json:"type"`
	Cost   float64 `json:"total_cost"`
	Inputs []int64 `json:"input_operator_ids,omitempty"`
}

// pollQueryPlans explains every top statement not already covered by
// the checkpoint, reads back the resulting operator tree, and returns
// one log record per newly explained statement. Statements already
// explained are skipped entirely — EXPLAIN PLAN FOR is cheap (it
// plans, never executes, confirmed by IBM's own docs) but there is no
// reason to repeat it for a statement whose plan cannot have changed
// since the last poll within the same collection interval.
func pollQueryPlans(ctx context.Context, db *sql.DB, hostname, database string, store storage.Client) (plog.Logs, error) {
	cp, err := loadQueryPlansCheckpoint(ctx, store)
	if err != nil {
		return plog.Logs{}, fmt.Errorf("load query plans checkpoint: %w", err)
	}
	explained := make(map[string]bool, len(cp.ExplainedIDs))
	for _, id := range cp.ExplainedIDs {
		explained[id] = true
	}

	rows, err := db.QueryContext(ctx, queryTopStatements)
	if err != nil {
		return plog.Logs{}, fmt.Errorf("query top statements: %w", err)
	}
	type stmt struct {
		id   string
		text string
	}
	var toExplain []stmt
	for rows.Next() {
		var rawID []byte
		var text string
		if err := rows.Scan(&rawID, &text); err != nil {
			rows.Close()
			return plog.Logs{}, fmt.Errorf("scan top statement: %w", err)
		}
		id := hex.EncodeToString(rawID)
		if !explained[id] {
			toExplain = append(toExplain, stmt{id: id, text: text})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return plog.Logs{}, fmt.Errorf("iterate top statements: %w", err)
	}
	rows.Close()

	ld := plog.NewLogs()
	if len(toExplain) == 0 {
		return ld, nil
	}
	rl := ld.ResourceLogs().AppendEmpty()
	setResourceAttrs(rl.Resource(), hostname, database)
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("github.com/last9/db2luwreceiver")

	for _, s := range toExplain {
		explainTime, ops, err := explainOne(ctx, db, s.text)
		if err != nil {
			// A single bad statement (one EXPLAIN can't plan, e.g. a
			// transient catalog lock) shouldn't drop every other
			// statement's plan this poll.
			continue
		}
		planJSON, err := json.Marshal(ops)
		if err != nil {
			continue
		}

		// Attribute names match ibmireceiver's own Db2 query-plan log
		// records exactly (db.system.name, event.name, db.query.text,
		// db2.query_plan): both receivers emit the same OTel-standard
		// shape for the same underlying signal, so a dashboard or
		// query built against one Db2 product's plans works unchanged
		// against the other.
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(explainTime))
		lr.Body().SetStr("Db2 LUW query plan")
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		attrs := lr.Attributes()
		attrs.PutStr("db.system.name", "db2")
		attrs.PutStr("event.name", "db.server.query_plan")
		attrs.PutStr("db.query.text", s.text)
		attrs.PutStr("db2.query_plan", string(planJSON))
		attrs.PutStr("db2.query.executable_id", s.id)

		explained[s.id] = true
		cp.ExplainedIDs = append(cp.ExplainedIDs, s.id)
	}
	if len(cp.ExplainedIDs) > maxTrackedPlans {
		cp.ExplainedIDs = cp.ExplainedIDs[len(cp.ExplainedIDs)-maxTrackedPlans:]
	}

	if err := saveQueryPlansCheckpoint(ctx, store, cp); err != nil {
		return plog.Logs{}, fmt.Errorf("save query plans checkpoint: %w", err)
	}
	return ld, nil
}

// explainOne runs EXPLAIN PLAN FOR on one statement, then reads back
// its operator tree. EXPLAIN_TIME (confirmed live as a real,
// microsecond-precision TIMESTAMP column) identifies exactly this
// EXPLAIN call's rows, so a concurrent poll's rows in the same shared
// SYSTOOLS.EXPLAIN_OPERATOR table are never mixed into this one.
func explainOne(ctx context.Context, db *sql.DB, stmtText string) (time.Time, []explainOperator, error) {
	if _, err := db.ExecContext(ctx, explainPlanPrefix+stmtText); err != nil {
		return time.Time{}, nil, err
	}

	var explainTime time.Time
	row := db.QueryRowContext(ctx, `SELECT MAX(EXPLAIN_TIME) FROM SYSTOOLS.EXPLAIN_STATEMENT`)
	if err := row.Scan(&explainTime); err != nil {
		return time.Time{}, nil, err
	}

	opRows, err := db.QueryContext(ctx, `
		SELECT o.OPERATOR_ID, o.OPERATOR_TYPE, o.TOTAL_COST
		FROM SYSTOOLS.EXPLAIN_OPERATOR o
		WHERE o.EXPLAIN_TIME = ?
		ORDER BY o.OPERATOR_ID`, explainTime)
	if err != nil {
		return time.Time{}, nil, err
	}
	defer opRows.Close()

	var ops []explainOperator
	for opRows.Next() {
		var op explainOperator
		if err := opRows.Scan(&op.ID, &op.Type, &op.Cost); err != nil {
			return time.Time{}, nil, err
		}
		ops = append(ops, op)
	}
	if err := opRows.Err(); err != nil {
		return time.Time{}, nil, err
	}

	// Index by position, not by a pointer taken during the append
	// loop above: append can reallocate ops' backing array, which
	// would silently invalidate any &ops[i] pointer stored earlier
	// (confirmed live — an earlier version of this code stored such
	// pointers in byID and every operator's Inputs came back empty).
	indexByID := make(map[int64]int, len(ops))
	for i, op := range ops {
		indexByID[op.ID] = i
	}

	streamRows, err := db.QueryContext(ctx, `
		SELECT SOURCE_ID, TARGET_ID FROM SYSTOOLS.EXPLAIN_STREAM
		WHERE EXPLAIN_TIME = ? AND SOURCE_ID > 0`, explainTime)
	if err != nil {
		return time.Time{}, nil, err
	}
	defer streamRows.Close()
	for streamRows.Next() {
		var sourceID, targetID int64
		if err := streamRows.Scan(&sourceID, &targetID); err != nil {
			return time.Time{}, nil, err
		}
		if idx, ok := indexByID[targetID]; ok {
			ops[idx].Inputs = append(ops[idx].Inputs, sourceID)
		}
	}
	if err := streamRows.Err(); err != nil {
		return time.Time{}, nil, err
	}

	return explainTime, ops, nil
}

func loadQueryPlansCheckpoint(ctx context.Context, store storage.Client) (queryPlansCheckpoint, error) {
	b, err := store.Get(ctx, queryPlansCheckpointKey)
	if err != nil {
		return queryPlansCheckpoint{}, err
	}
	if len(b) == 0 {
		return queryPlansCheckpoint{}, nil
	}
	var cp queryPlansCheckpoint
	if err := json.Unmarshal(b, &cp); err != nil {
		return queryPlansCheckpoint{}, fmt.Errorf("unmarshal query plans checkpoint: %w", err)
	}
	return cp, nil
}

func saveQueryPlansCheckpoint(ctx context.Context, store storage.Client, cp queryPlansCheckpoint) error {
	b, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("marshal query plans checkpoint: %w", err)
	}
	return store.Set(ctx, queryPlansCheckpointKey, b)
}
