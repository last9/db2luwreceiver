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
// `SYSPROC.AUDIT_ARCHIVE` — a real SQL-callable table function
// (confirmed live against SYSCAT.ROUTINES), not the db2audit CLP
// command, so archiving needs only a SECADM/EXECUTE grant over the
// SQL connection, no OS shell access and no SYSADM authority — then
// extracts it with the `db2audit extract delasc` CLP command, which
// is kept as-is: `SYSPROC.AUDIT_DELIM_EXTRACT`, the SQL-callable
// extract equivalent, exists but its delimited output has an
// undocumented column-padding shape that doesn't match delasc's
// standard quoted-CSV layout (confirmed live, and confirmed
// undocumented — no IBM Db2 11.5/12.1 doc page describes it), so
// reusing it here would mean guessing a security-sensitive parser's
// column indices rather than knowing them. This is deliberately the
// database-scoped log, not the instance-scoped one: confirmed live
// that security-relevant database-object events (GRANT/REVOKE,
// authorization-check failures against a table) only land here, and
// only once a `CREATE AUDIT POLICY ... CATEGORIES SECMAINT STATUS
// BOTH, CHECKING STATUS BOTH, AUDIT STATUS BOTH ERROR TYPE NORMAL` +
// `AUDIT DATABASE USING POLICY <name>` has been applied via SQL (the
// legacy instance-level `db2audit configure`/`start` CLP path, by
// contrast, only captures db2audit's own CLI invocations and true
// instance-scope events — confirmed live it does NOT catch GRANT or
// an authorization failure on a database object).
//
// Both AUDIT_ARCHIVE and the db2audit extract CLP command run on /
// write to the Db2 *server's* own filesystem, not back over the SQL
// connection to the client (confirmed live for AUDIT_ARCHIVE: its
// output file lands inside the database container, never on the
// calling host) — so this still requires running on the same host as
// the Db2 instance to read archiveDir/extractDir off the local
// filesystem. A theoretical pure-SQL readback via `SELECT * FROM
// EXTERNAL '<path>' (...)` was tried and tested live on two
// independent container runtimes (Docker/amd64 and podman/ppc64le):
// both failed identically with SQL20569N reason code 1, traced to the
// db2fmp fenced-mode process failing to open even a trivial
// hand-written file — a real limitation of the Db2 LUW Community
// Edition container image itself, not a syntax or permissions issue,
// so same-host deployment for this one signal stands. Parses the
// AUDIT, SECMAINT and CHECKING category files (column layout from the
// instance's own sqllib/misc/db2audit.ddl, confirmed live against a
// real Db2 12.1 instance), emits one log record per new row, and
// removes the extracted files once parsed.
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

	for _, cat := range []string{"audit", "secmaint", "checking"} {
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

// runDB2AuditExtract shells out to `db2audit extract delasc`, the
// CLP command, deliberately not SYSPROC.AUDIT_DELIM_EXTRACT: the SQL
// routine's delimited output has an undocumented column-padding shape
// (confirmed live, confirmed undocumented in IBM's Db2 11.5/12.1
// docs) that does not match the delasc layout the parser below is
// calibrated against, so using it would mean guessing column indices
// for a security-sensitive signal rather than knowing them.
func runDB2AuditExtract(ctx context.Context, archiveDir, archivedFile, extractDir string) error {
	cmd := exec.CommandContext(ctx, "db2audit", "extract", "delasc", "to", extractDir,
		"from", "path", archiveDir, "files", archivedFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func cleanExtractDir(dir string) {
	for _, cat := range []string{"audit", "checking", "context", "execute", "objmaint", "secmaint", "sysadmin", "validate"} {
		os.Remove(filepath.Join(dir, cat+".del"))
	}
	os.Remove(filepath.Join(dir, "auditlobs"))
}

// auditColIdx / secmaintColIdx: 0-based column positions from
// sqllib/misc/db2audit.ddl, confirmed against the shipped DDL on a
// real Db2 12.1 instance (not assumed from older-version docs).
const (
	auditColTimestamp = 0
	auditColCategory  = 1
	auditColEvent     = 2
	auditColStatus    = 4
	auditColUserID    = 5
	auditColAuthID    = 6
	auditColDatabase  = 7

	secmaintColTimestamp = 0
	secmaintColEvent     = 2
	secmaintColStatus    = 4
	secmaintColAuthID    = 7
	secmaintColObjSchema = 15
	secmaintColObjName   = 16
	secmaintColObjType   = 17
	secmaintColGrantor   = 18
	secmaintColGrantee   = 19
	secmaintColPrivAuth  = 21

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
			if err.Error() == "EOF" {
				break
			}
			return err
		}
		if len(rec) < 8 {
			continue
		}

		ts, err := time.Parse("2006-01-02-15.04.05.000000", rec[0])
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
		status, _ := strconv.Atoi(strings.Trim(rec[auditColStatus], `"`))
		attrs.PutInt("db2.audit.status", int64(status))

		switch category {
		case "audit":
			event := strings.Trim(rec[auditColEvent], `"`)
			authID := strings.Trim(rec[auditColAuthID], `"`)
			attrs.PutStr("event.name", "db2.audit."+strings.ToLower(event))
			attrs.PutStr("db2.audit.event", event)
			attrs.PutStr("db2.audit.auth_id", authID)
			lr.Body().SetStr(fmt.Sprintf("Db2 LUW audit: %s by %s (status %d)", event, authID, status))
		case "secmaint":
			event := strings.Trim(rec[secmaintColEvent], `"`)
			grantor := strings.Trim(rec[secmaintColGrantor], `"`)
			grantee := strings.Trim(rec[secmaintColGrantee], `"`)
			objName := strings.Trim(rec[secmaintColObjName], `"`)
			objType := strings.Trim(rec[secmaintColObjType], `"`)
			attrs.PutStr("event.name", "db2.audit.secmaint")
			attrs.PutStr("db2.audit.event", event)
			attrs.PutStr("db2.audit.grantor", grantor)
			attrs.PutStr("db2.audit.grantee", grantee)
			attrs.PutStr("db2.audit.object_name", objName)
			attrs.PutStr("db2.audit.object_type", objType)
			lr.Body().SetStr(fmt.Sprintf("Db2 LUW security change: %s on %s %s, %s -> %s", event, objType, objName, grantor, grantee))
		case "checking":
			event := strings.Trim(rec[checkingColEvent], `"`)
			authID := strings.Trim(rec[checkingColAuthID], `"`)
			objName := strings.Trim(rec[checkingColObjName], `"`)
			objType := strings.Trim(rec[checkingColObjType], `"`)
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
