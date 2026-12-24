// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/collector/extension/experimental/storage"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
)

const db2AuditCheckpointKey = "db2audit_last_timestamp"

// db2auditCheckpoint tracks the last AUDIT/SECMAINT record timestamp
// already emitted, same shape as db2diagCheckpoint and for the same
// reason: db2audit's own TIMESTAMP column is microsecond-precision but
// nothing guarantees uniqueness across a restart boundary.
type db2auditCheckpoint struct {
	Timestamp       time.Time `json:"timestamp"`
	SeenAtTimestamp []string  `json:"seen_at_timestamp"`
}

// pollDB2Audit rotates the *database-scoped* audit log via
// `SYSPROC.AUDIT_ARCHIVE` (a real SQL-callable routine, confirmed live
// against SYSCAT.ROUTINES — no db2audit CLP invocation, no SYSADM
// authority needed for this step) and extracts it via the `db2audit
// extract delasc` CLP command.
//
// Extraction deliberately still shells out, even though Db2 also
// offers a SQL-callable `SYSPROC.AUDIT_DELIM_EXTRACT`: that routine's
// delimited output format is undocumented by IBM, and empirical
// reverse-engineering (generating marker events and diffing its
// output field-by-field against the CLI's trusted, documented delasc
// layout) found it is NOT safe to parse by fixed column position — an
// empty SMALLINT/INTEGER field silently renders as 3 comma-separated
// slots instead of 1, shifting every later column with no way to
// detect the shift from the data itself. Confirmed live against a
// real pilot Db2 instance: a CHECKING row's OBJNAME/OBJTYPE landed 6
// columns off from where the (non-shifted) marker-event derivation
// had put them, purely because one earlier integer column (PKGSECNUM)
// happened to be empty. A position-based parser for a security signal
// cannot carry that kind of silent, undetectable corruption risk, so
// the CLI's quoted, unambiguous CSV format is used instead for this
// step — this receiver's *ColIdx constants are calibrated against
// that delasc layout (documented in sqllib/misc/db2audit.ddl).
//
// This is deliberately the database-scoped log, not the instance-
// scoped one: confirmed live that security-relevant database-object
// events (authorization-check failures against a table) only land
// here, and only once a `CREATE AUDIT POLICY ... CATEGORIES CHECKING
// STATUS BOTH, AUDIT STATUS BOTH ERROR TYPE NORMAL` + `AUDIT DATABASE
// USING POLICY <name>` has been applied via SQL (the legacy instance-
// level `db2audit configure`/`start` CLP path, by contrast, only
// captures db2audit's own CLI invocations and true instance-scope
// events — confirmed live it does NOT catch an authorization failure
// on a database object). GRANT/REVOKE tracking (the SECMAINT
// category) no longer goes through this path at all — see
// pollDB2AuditSecmaint, a pure-SQL alternative with no same-host
// requirement.
//
// AUDIT_ARCHIVE runs inside the Db2 engine process and writes its
// output to the Db2 *server's* own filesystem, not back over the SQL
// connection to the client (confirmed live: the file lands inside the
// database container, never on the calling host) — and `db2audit
// extract` needs OS shell access on that same host. So this still
// requires running on the same host as the Db2 instance, and this is
// the one db2_audit sub-feature (CHECKING, i.e. denied-access
// detection) where that's unavoidable: every SQL-only alternative was
// checked and ruled out (MON_GET_CONNECTION has no denial-status
// column; CHANGE HISTORY and ACTIVITIES event monitors don't fire on
// a denied check; SYSCAT privilege tables show only current grants,
// not a denial history; db2diag.log via PD_GET_LOG_MSGS doesn't log
// routine SQL0551N errors). Inspecting the db2audit binary's own
// symbol table (it's proprietary but not stripped) confirmed why:
// `sqlr_audit_checking` lives inside the Db2 relational engine's own
// core library and writes directly to the binary log from inside the
// authorization-check code path itself — there is no SQL-layer tap
// point to intercept it from, by design, not by omission. A
// theoretical pure-SQL readback via `SELECT * FROM EXTERNAL '<path>'
// (...)` was also tried and tested live on two independent container
// runtimes (Docker/amd64 and podman/ppc64le): both failed identically
// with SQL20569N reason code 1, traced to the db2fmp fenced-mode
// process failing to open even a trivial hand-written file — a real
// limitation of the Db2 LUW Community Edition container image itself,
// not a syntax or permissions issue. Emits one log record per new
// row, and removes the extracted files once parsed.
func pollDB2Audit(ctx context.Context, db *sql.DB, hostname, database, archivePath string, store storage.Client, initialLookback time.Duration) (plog.Logs, db2auditCheckpoint, error) {
	cp, err := loadDB2AuditCheckpoint(ctx, store, initialLookback)
	if err != nil {
		return plog.Logs{}, db2auditCheckpoint{}, fmt.Errorf("load db2audit checkpoint: %w", err)
	}

	archiveDir := filepath.Join(archivePath, "archive")
	extractDir := filepath.Join(archivePath, "extract")
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return plog.Logs{}, db2auditCheckpoint{}, fmt.Errorf("mkdir archive dir: %w", err)
	}
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		return plog.Logs{}, db2auditCheckpoint{}, fmt.Errorf("mkdir extract dir: %w", err)
	}

	archived, err := runDB2AuditArchive(ctx, db, database, archiveDir)
	if err != nil {
		return plog.Logs{}, db2auditCheckpoint{}, fmt.Errorf("AUDIT_ARCHIVE: %w", err)
	}
	if archived == "" {
		// Nothing new since the last archive; not an error.
		return plog.NewLogs(), cp, nil
	}
	defer os.Remove(filepath.Join(archiveDir, archived))

	if err := runDB2AuditExtract(ctx, archiveDir, archived, extractDir); err != nil {
		return plog.Logs{}, db2auditCheckpoint{}, fmt.Errorf("db2audit extract: %w", err)
	}
	defer cleanExtractDir(extractDir)

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	setResourceAttrs(rl.Resource(), hostname, database)
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("github.com/last9/db2luwreceiver")

	newCP := db2auditCheckpoint{Timestamp: cp.Timestamp, SeenAtTimestamp: cp.SeenAtTimestamp}
	alreadySeen := make(map[string]bool, len(cp.SeenAtTimestamp))
	for _, id := range cp.SeenAtTimestamp {
		alreadySeen[id] = true
	}

	for _, cat := range []string{"audit", "checking"} {
		path := filepath.Join(extractDir, cat+".del")
		if err := appendDB2AuditRecords(sl, path, cat, &newCP, alreadySeen); err != nil {
			return plog.Logs{}, db2auditCheckpoint{}, fmt.Errorf("parse %s.del: %w", cat, err)
		}
	}

	return ld, newCP, nil
}

// runDB2AuditArchive calls SYSPROC.AUDIT_ARCHIVE(dir, dbpartitionnum)
// — confirmed live via SYSCAT.ROUTINEPARMS as a table function
// returning (DBPARTITIONNUM, PATH, FILE, SQLCODE, SQLSTATE, SQLERRMC,
// MEMBER) — to rotate db2audit's active database-scoped log into dir,
// and returns the archived file's base name, or "" if nothing was
// written. -1 for dbpartitionnum targets the local (non-partitioned)
// database, confirmed live. Unlike the legacy `db2audit archive` CLP
// command, this returns zero rows (not an error) when there is
// nothing new to archive — confirmed live — so no AUD0003N-style
// false-error workaround is needed here.
func runDB2AuditArchive(ctx context.Context, db *sql.DB, database, dir string) (string, error) {
	rows, err := db.QueryContext(ctx, `SELECT FILE, SQLCODE, SQLERRMC FROM TABLE(SYSPROC.AUDIT_ARCHIVE(?, -1)) AS T`, dir)
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var file string
	var sqlcode int
	var sqlerrmc sql.NullString
	found := false
	for rows.Next() {
		if err := rows.Scan(&file, &sqlcode, &sqlerrmc); err != nil {
			return "", err
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if !found {
		return "", nil
	}
	if sqlcode != 0 {
		return "", fmt.Errorf("AUDIT_ARCHIVE sqlcode %d: %s", sqlcode, sqlerrmc.String)
	}
	return file, nil
}

// runDB2AuditExtract shells out to `db2audit extract delasc` — see
// pollDB2Audit's doc comment for why the SQL-callable
// AUDIT_DELIM_EXTRACT alternative isn't used here. delasc's quoted
// CSV layout is documented in sqllib/misc/db2audit.ddl and is what
// this receiver's *ColIdx constants are calibrated against.
func runDB2AuditExtract(ctx context.Context, archiveDir, archivedFile, extractDir string) error {
	cmd := exec.CommandContext(ctx, "db2audit", "extract", "delasc", "to", extractDir, "from", "path", archiveDir, "files", archivedFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func cleanExtractDir(dir string) {
	for _, cat := range []string{"audit", "checking", "context", "execute", "objmaint", "secmaint", "sysadmin", "validate"} {
		os.Remove(filepath.Join(dir, cat+".del"))
	}
	os.Remove(filepath.Join(dir, "auditlobs"))
}

// auditColIdx / checkingColIdx: 0-based column positions in the CLI's
// `db2audit extract delasc` quoted-CSV output, per
// sqllib/misc/db2audit.ddl's documented column order for the AUDIT
// and CHECKING category files (AUDIT, SECMAINT and CHECKING share the
// same first 8 columns; SECMAINT is no longer parsed here at all —
// see pollDB2AuditSecmaint).
const (
	auditColTimestamp = 0
	auditColCategory  = 1
	auditColEvent     = 2
	auditColStatus    = 4
	auditColUserID    = 5
	auditColAuthID    = 6
	auditColDatabase  = 7

	checkingColEvent     = 2
	checkingColStatus    = 4
	checkingColAuthID    = 7
	checkingColObjSchema = 15
	checkingColObjName   = 16
	checkingColObjType   = 17
)

func appendDB2AuditRecords(sl plog.ScopeLogs, path, category string, cp *db2auditCheckpoint, alreadySeen map[string]bool) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	for {
		rec, err := r.Read()
		if err != nil {
			break // EOF, or a malformed trailing line — either way, stop
		}
		if len(rec) <= auditColTimestamp {
			continue
		}

		ts, err := time.Parse("2006-01-02-15.04.05.000000", rec[auditColTimestamp])
		if err != nil {
			continue // not a data row (e.g. a stray header or malformed line)
		}
		if !ts.After(cp.Timestamp) {
			identity := category + "|" + strings.Join(rec, "|")
			if ts.Equal(cp.Timestamp) && alreadySeen[identity] {
				continue
			}
			if ts.Before(cp.Timestamp) {
				continue
			}
		}

		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
		attrs := lr.Attributes()
		attrs.PutStr("db2.audit.category", category)
		status, _ := strconv.Atoi(recAt(rec, auditColStatus))
		attrs.PutInt("db2.audit.status", int64(status))

		switch category {
		case "audit":
			event := recAt(rec, auditColEvent)
			authID := recAt(rec, auditColAuthID)
			attrs.PutStr("event.name", "db2.audit."+strings.ToLower(event))
			attrs.PutStr("db2.audit.event", event)
			attrs.PutStr("db2.audit.auth_id", authID)
			lr.Body().SetStr(fmt.Sprintf("Db2 LUW audit: %s by %s (status %d)", event, authID, status))
		case "checking":
			event := recAt(rec, checkingColEvent)
			authID := recAt(rec, checkingColAuthID)
			objName := recAt(rec, checkingColObjName)
			objType := recAt(rec, checkingColObjType)
			attrs.PutStr("event.name", "db2.audit.checking")
			attrs.PutStr("db2.audit.event", event)
			attrs.PutStr("db2.audit.auth_id", authID)
			attrs.PutStr("db2.audit.object_name", objName)
			attrs.PutStr("db2.audit.object_type", objType)
			outcome := "allowed"
			if status != 0 {
				outcome = "denied"
			}
			lr.Body().SetStr(fmt.Sprintf("Db2 LUW authorization check: %s on %s %s by %s (%s)", event, objType, objName, authID, outcome))
		}
		attrs.PutStr("db.system.name", "db2")

		if ts.After(cp.Timestamp) {
			cp.Timestamp = ts
			cp.SeenAtTimestamp = nil
			alreadySeen = make(map[string]bool)
		}
		if ts.Equal(cp.Timestamp) {
			identity := category + "|" + strings.Join(rec, "|")
			cp.SeenAtTimestamp = append(cp.SeenAtTimestamp, identity)
			alreadySeen[identity] = true
		}
	}
	return nil
}

// recAt returns rec[i], or "" if the row is shorter than expected —
// delasc's trailing columns can be genuinely absent on some event
// types (e.g. AUDIT category rows are much shorter than CHECKING
// ones).
func recAt(rec []string, i int) string {
	if i < 0 || i >= len(rec) {
		return ""
	}
	return rec[i]
}

// secmaintEventMonitorName is the fixed name of the CHANGE HISTORY
// event monitor this receiver expects to find already created against
// the target database (setup is documented in README.md — it's a
// one-time DDL step, not something the receiver creates itself, since
// CREATE EVENT MONITOR needs SQLADM/DBADM authority and a dedicated
// table space, both deployment-time decisions).
const secmaintEventMonitorName = "L9DB2AUDITSECMAINT"

// secmaintTargetTable is the DDL event monitor's own fixed target
// table name for a monitor created with this name — confirmed live
// via SYSCAT.TABLES: CREATE EVENT MONITOR <name> FOR CHANGE HISTORY
// ... WRITE TO TABLE always creates <group>_<name>, and DDLSECURITY/
// DDLALL events land in the DDLSTMTEXEC group.
const secmaintTargetTable = "DDLSTMTEXEC_" + secmaintEventMonitorName

// pollDB2AuditSecmaint reads GRANT/REVOKE/security-DDL events via a
// `CREATE EVENT MONITOR ... FOR CHANGE HISTORY WHERE EVENT IN
// (DDLSECURITY) WRITE TO TABLE` event monitor — a genuinely better
// replacement for the old SECMAINT category than anything
// db2audit-based: confirmed live (generated real GRANT/REVOKE
// statements, saw them land in the monitor's own plain table with the
// verbatim DDL text) that this is pure SQL end to end — no archive
// step, no extract step, no server-local file ever created, so this
// is the one db2_audit sub-signal with NO same-host requirement at
// all. It does not need the `db2audit` binary, SYSADM authority, or
// an audit policy; it only needs the event monitor to exist and be
// active (SET EVENT MONITOR <name> STATE 1), which is a one-time
// setup step documented in README.md.
//
// This deliberately does not cover denied-access checks (the CHECKING
// category) — confirmed live that CHANGE HISTORY event monitors only
// fire on DDL *execution*, never on an authorization failure. See
// pollDB2Audit's doc comment for the full account of why that
// specific signal has no SQL-only alternative and still needs
// db2audit + same-host.
func pollDB2AuditSecmaint(ctx context.Context, db *sql.DB, hostname, database string, store storage.Client, initialLookback time.Duration) (plog.Logs, time.Time, error) {
	last, err := loadDB2AuditSecmaintCheckpoint(ctx, store, initialLookback)
	if err != nil {
		return plog.Logs{}, time.Time{}, fmt.Errorf("load db2audit_secmaint checkpoint: %w", err)
	}

	rows, err := db.QueryContext(ctx, `SELECT EVENT_TIMESTAMP, DDL_CLASSIFICATION, STMT_TEXT FROM `+secmaintTargetTable+` WHERE EVENT_TIMESTAMP > ? ORDER BY EVENT_TIMESTAMP`, last)
	if err != nil {
		return plog.Logs{}, time.Time{}, fmt.Errorf("query %s: %w", secmaintTargetTable, err)
	}
	defer rows.Close()

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	setResourceAttrs(rl.Resource(), hostname, database)
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("github.com/last9/db2luwreceiver")

	newLast := last
	for rows.Next() {
		var ts time.Time
		var classification, stmt string
		if err := rows.Scan(&ts, &classification, &stmt); err != nil {
			return plog.Logs{}, time.Time{}, fmt.Errorf("scan %s row: %w", secmaintTargetTable, err)
		}

		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
		attrs := lr.Attributes()
		attrs.PutStr("db2.audit.category", "secmaint")
		attrs.PutStr("event.name", "db2.audit.secmaint")
		attrs.PutStr("db2.audit.ddl_classification", classification)
		attrs.PutStr("db.system.name", "db2")
		lr.Body().SetStr(fmt.Sprintf("Db2 LUW security change: %s", stmt))

		if ts.After(newLast) {
			newLast = ts
		}
	}
	if err := rows.Err(); err != nil {
		return plog.Logs{}, time.Time{}, fmt.Errorf("iterate %s: %w", secmaintTargetTable, err)
	}

	return ld, newLast, nil
}

func loadDB2AuditSecmaintCheckpoint(ctx context.Context, store storage.Client, initialLookback time.Duration) (time.Time, error) {
	b, err := store.Get(ctx, db2AuditCheckpointKey+"_secmaint")
	if err != nil {
		return time.Time{}, err
	}
	if len(b) == 0 {
		return time.Now().Add(-initialLookback), nil
	}
	var ts time.Time
	if err := json.Unmarshal(b, &ts); err != nil {
		return time.Time{}, fmt.Errorf("unmarshal db2audit_secmaint checkpoint: %w", err)
	}
	return ts, nil
}

func saveDB2AuditSecmaintCheckpoint(ctx context.Context, store storage.Client, ts time.Time) error {
	b, err := json.Marshal(ts)
	if err != nil {
		return fmt.Errorf("marshal db2audit_secmaint checkpoint: %w", err)
	}
	return store.Set(ctx, db2AuditCheckpointKey+"_secmaint", b)
}

func loadDB2AuditCheckpoint(ctx context.Context, store storage.Client, initialLookback time.Duration) (db2auditCheckpoint, error) {
	b, err := store.Get(ctx, db2AuditCheckpointKey)
	if err != nil {
		return db2auditCheckpoint{}, err
	}
	if len(b) == 0 {
		return db2auditCheckpoint{Timestamp: time.Now().Add(-initialLookback)}, nil
	}
	var cp db2auditCheckpoint
	if err := json.Unmarshal(b, &cp); err != nil {
		return db2auditCheckpoint{}, fmt.Errorf("unmarshal db2audit checkpoint: %w", err)
	}
	return cp, nil
}

func saveDB2AuditCheckpoint(ctx context.Context, store storage.Client, cp db2auditCheckpoint) error {
	b, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("marshal db2audit checkpoint: %w", err)
	}
	return store.Set(ctx, db2AuditCheckpointKey, b)
}
