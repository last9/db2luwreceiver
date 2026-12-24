// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"errors"
	"time"

	"go.opentelemetry.io/collector/component"
)

// MetricsConfig toggles each metric scraper group. All default true,
// matching ibmireceiver's convention: a user who wants a subset sets
// the others to false explicitly, rather than opting into everything.
//
// Grouping mirrors Datadog's own ibm_db2 check (confirmed against its
// metadata.csv, 81 metrics total) so a side-by-side coverage claim
// maps cleanly: every group here corresponds to one or more
// MON_GET_* table functions Datadog's check also reads.
type MetricsConfig struct {
	// Database covers instance- and database-wide counters that don't
	// fit a per-object group below: connections, commits/rollbacks,
	// CPU time, sorts, hash joins, lock counts/waits/timeouts/
	// deadlocks/escalations, row/wait counters. Datadog's own check
	// groups locks separately; here they're part of Database since
	// both come off the same single MON_GET_DATABASE(-2) call — no
	// separate toggle, to avoid querying it twice for a split that
	// doesn't exist at the SQL level.
	Database bool `mapstructure:"database"`

	// Bufferpool: hit ratios (overall + per page type: data, index,
	// column-organized, XDA) and logical/physical read counts, at both
	// bufferpool and bufferpool-group scope. MON_GET_BUFFERPOOL.
	Bufferpool bool `mapstructure:"bufferpool"`

	// Tablespace: size, usable size, used size, utilization percent.
	// MON_GET_TABLESPACE; percent and byte values are computed from
	// TBSP_USED_PAGES / TBSP_TOTAL_PAGES / TBSP_USABLE_PAGES *
	// TBSP_PAGE_SIZE — MON_GET_TABLESPACE has no direct byte or
	// percent column (confirmed live against Db2 12.1 Community
	// Edition).
	Tablespace bool `mapstructure:"tablespace"`

	// Log: active log space used/available/utilized (in 4KiB blocks),
	// log read/write page counts, disk wait time. MON_GET_DATABASE(-2)
	// and MON_GET_TRANSACTION_LOG.
	Log bool `mapstructure:"log"`

	// Table: per-table row count, estimated size, rows read, scans,
	// overflow accesses, and rows inserted/updated/deleted per second.
	// SYSCAT.TABLES for identity/estimates plus MON_GET_TABLE for
	// activity counters.
	Table bool `mapstructure:"table"`

	// Index: per-index scans, index-only scans, key updates, and
	// estimated size. MON_GET_INDEX.
	Index bool `mapstructure:"index"`

	// Backup: time since the latest completed database backup, read
	// off MON_GET_DATABASE's LAST_BACKUP column (matches Datadog's own
	// ibm_db2.backup.latest exactly, confirmed against its source).
	Backup bool `mapstructure:"backup"`

	// Queries covers per-statement counters from the package cache
	// (MON_GET_PKG_CACHE_STMT) — execution count, CPU time, lock
	// waits/wait time, rows read/returned. Default false, matching
	// Datadog's own framing of this as an opt-in "Database Monitoring"
	// preview: it needs an extra grant beyond every other metric group
	// here (GRANT EXECUTE ON FUNCTION SYSPROC.MON_GET_PKG_CACHE_STMT,
	// confirmed live — every other MON_GET_* function used elsewhere
	// in this receiver needed no such grant), and reads cached SQL
	// text, a materially different privacy footprint than a count or
	// gauge.
	Queries bool `mapstructure:"queries"`
}

// LogsConfig toggles log sources. DB2Diag reads db2diag.log content
// through SYSPROC.PD_GET_LOG_MSGS, a table function Db2 itself
// exposes over the same SQL connection — confirmed live there is no
// filesystem/file-path access needed (unlike a naive file-tail
// design), so this needs no path field, just a checkpoint
// (TIMESTAMP-based, like ibmireceiver's history_log poller). Defaults
// false only because an operator may not want extra log volume by
// default, not because of any missing-authority concern: no special
// grant was needed to query it on a stock instance (confirmed live).
type LogsConfig struct {
	DB2Diag bool `mapstructure:"db2diag"`

	// QueryPlans captures EXPLAIN PLAN FOR output for the top
	// (by execution count) statements in the package cache, as log
	// records. Needs one one-time setup step this receiver runs
	// itself (CALL SYSPROC.SYSINSTALLOBJECTS, confirmed live and
	// idempotent) to create the stock EXPLAIN tables under SYSTOOLS —
	// no activity event monitor, no DBM CFG change. Default false:
	// EXPLAIN PLAN FOR never executes the statement itself, but it
	// does write rows into SYSTOOLS.EXPLAIN_* on every new statement
	// seen, which is still write activity an operator may want to
	// opt into deliberately rather than get by default.
	QueryPlans bool `mapstructure:"query_plans"`

	// DB2Audit polls Db2's native audit facility (db2audit) for the
	// AUDIT and CHECKING categories — the Db2 LUW analog of IBM i's
	// QAUDJRN-based audit_journal log, and specifically the only
	// signal in this receiver that requires same-host deployment.
	// db2audit writes a binary log file on the Db2 server's own
	// filesystem: this receiver rotates it via `SYSPROC.AUDIT_ARCHIVE`,
	// a real SQL-callable table function (confirmed live, needs only a
	// SECADM/EXECUTE grant, no OS shell access), then reads it via the
	// `db2audit extract delasc` CLP command — kept as a shell-out
	// deliberately, because the SQL equivalent
	// (`SYSPROC.AUDIT_DELIM_EXTRACT`) produces an undocumented,
	// variable-width column layout (confirmed live: an empty
	// SMALLINT/INTEGER field silently shifts every later column by 2,
	// with no way to detect the shift from the data itself — unsafe to
	// parse by position for a security signal) that this receiver's
	// parser cannot safely rely on. Both the archive and extract steps
	// write their output to the Db2 server's own filesystem, not back
	// over the SQL connection, so this only works when the collector
	// runs on the same host as the Db2 instance (not true of every
	// other signal here, which are all remote-SQL-only, including
	// DB2AuditSecmaint below). Every SQL-only alternative for the
	// CHECKING category (denied-access detection) was checked and
	// ruled out: MON_GET_CONNECTION has no denial-status column, no
	// event monitor type fires on a denied authorization check, SYSCAT
	// privilege tables show only current grants, and db2diag.log
	// doesn't log routine SQL0551N errors — a denied check is written
	// only from inside the Db2 engine's own authorization-check code
	// path straight to db2audit's binary log, with no SQL-layer tap
	// point, confirmed by inspecting the (proprietary but unstripped)
	// db2audit binary's own symbol table.
	//
	// Needs a database-level audit policy already applied — confirmed
	// live that the legacy instance-level `db2audit configure`/`start`
	// is NOT enough: it only captures db2audit's own CLI invocations
	// and true instance-scope events, not an authorization-check
	// failure on a database object. The real setup is:
	//   CREATE AUDIT POLICY <name> CATEGORIES CHECKING STATUS BOTH,
	//     AUDIT STATUS BOTH ERROR TYPE NORMAL
	//   AUDIT DATABASE USING POLICY <name>
	// Default false: needs the above already applied (this receiver
	// does not create the policy itself, only reads what's already
	// configured), needs same-host deployment, and adds real disk I/O
	// for the archive/extract cycle every poll.
	DB2Audit bool `mapstructure:"db2_audit"`

	// DB2AuditSecmaint polls GRANT/REVOKE/security-DDL events — the
	// SECMAINT category — via a `CREATE EVENT MONITOR ... FOR CHANGE
	// HISTORY WHERE EVENT IN (DDLSECURITY) WRITE TO TABLE` event
	// monitor instead of db2audit. Confirmed live this is pure SQL end
	// to end: no archive step, no extract step, no server-local file
	// ever created, so unlike DB2Audit above this works from any host
	// that can reach the database over SQL — no same-host requirement
	// at all. Needs the event monitor already created and active
	// (SET EVENT MONITOR <name> STATE 1) — a one-time DDL setup step
	// documented in README.md, since CREATE EVENT MONITOR needs
	// SQLADM/DBADM authority and a dedicated table space, both
	// deployment-time decisions this receiver doesn't make for the
	// operator. Default false: needs the above already applied.
	DB2AuditSecmaint bool `mapstructure:"db2_audit_secmaint"`
}

// Config is db2luwreceiver's collector-YAML configuration.
type Config struct {
	Hostname string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	Database string `mapstructure:"database"`
	Username string `mapstructure:"username"`
	Password string `mapstructure:"password"`

	// DisableTLS connects over plain TCP instead of SSL. Default false
	// (TLS required) — see driver.Config's own doc for why most
	// pre-production instances need this set true.
	DisableTLS bool `mapstructure:"disable_tls"`

	CollectionInterval time.Duration `mapstructure:"collection_interval"`

	Metrics MetricsConfig `mapstructure:"metrics"`
	Logs    LogsConfig    `mapstructure:"logs"`

	// Storage names the file_storage extension instance used to
	// checkpoint db2diag.log's last-read TIMESTAMP. Required only when
	// logs.db2diag is enabled.
	Storage *component.ID `mapstructure:"storage"`

	// DB2AuditWorkDir is a local directory this receiver owns for
	// db2audit's archive/extract cycle (two subdirectories: archive/,
	// extract/). Required only when logs.db2_audit is enabled. Must be
	// writable by the same OS user the collector runs as, which must
	// also be able to run the db2audit CLP command (normally the Db2
	// instance owner).
	DB2AuditWorkDir string `mapstructure:"db2_audit_work_dir"`
}

func (c *Config) Validate() error {
	if c.Hostname == "" {
		return errors.New("host must be set")
	}
	if c.Database == "" {
		return errors.New("database must be set")
	}
	if c.Username == "" {
		return errors.New("username must be set")
	}
	if c.Password == "" {
		return errors.New("password must be set")
	}
	if c.CollectionInterval <= 0 {
		return errors.New("collection_interval must be positive")
	}
	if c.Logs.DB2Diag && c.Storage == nil {
		return errors.New("storage must be set when logs.db2diag is enabled (checkpoints need a file_storage extension)")
	}
	if c.Logs.DB2Audit {
		if c.Storage == nil {
			return errors.New("storage must be set when logs.db2_audit is enabled (checkpoints need a file_storage extension)")
		}
		if c.DB2AuditWorkDir == "" {
			return errors.New("db2_audit_work_dir must be set when logs.db2_audit is enabled")
		}
	}
	if c.Logs.DB2AuditSecmaint && c.Storage == nil {
		return errors.New("storage must be set when logs.db2_audit_secmaint is enabled (checkpoints need a file_storage extension)")
	}
	return nil
}
