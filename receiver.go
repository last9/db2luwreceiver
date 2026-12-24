// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/extension/experimental/storage"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver"
	"go.uber.org/zap"

	"github.com/last9/db2luwreceiver/db2luwreceiver/driver"
)

// db2luwReceiver backs both the receiver.Metrics and receiver.Logs
// OTel creates from this factory, matching ibmireceiver's pattern:
// each of createMetricsReceiver/createLogsReceiver builds its own
// instance from the same cfg, each opening its own connection.
type db2luwReceiver struct {
	set    receiver.Settings
	cfg    *Config
	logs   consumer.Logs
	metric consumer.Metrics

	db     *sql.DB
	cancel context.CancelFunc
	wg     sync.WaitGroup

	storage storage.Client
}

const db2diagPollInterval = 30 * time.Second

func newReceiver(set receiver.Settings, cfg *Config, metrics consumer.Metrics, logs consumer.Logs) *db2luwReceiver {
	return &db2luwReceiver{set: set, cfg: cfg, metric: metrics, logs: logs}
}

func (r *db2luwReceiver) Start(ctx context.Context, host component.Host) error {
	db, err := driver.Open(ctx, driver.Config{
		Hostname:   r.cfg.Hostname,
		Port:       r.cfg.Port,
		Database:   r.cfg.Database,
		Username:   r.cfg.Username,
		Password:   r.cfg.Password,
		DisableTLS: r.cfg.DisableTLS,
	})
	if err != nil {
		return fmt.Errorf("db2luwreceiver: connect to %s:%d/%s: %w", r.cfg.Hostname, r.cfg.Port, r.cfg.Database, err)
	}
	r.db = db
	r.set.Logger.Info("db2luwreceiver started", zap.String("host", r.cfg.Hostname), zap.String("database", r.cfg.Database))

	if r.logs != nil && (r.cfg.Logs.DB2Diag || r.cfg.Logs.QueryPlans || r.cfg.Logs.DB2Audit || r.cfg.Logs.DB2AuditSecmaint) {
		if r.cfg.Storage == nil {
			db.Close()
			return fmt.Errorf("db2luwreceiver: logs.db2diag, logs.query_plans, logs.db2_audit and logs.db2_audit_secmaint require checkpoint storage")
		}
		store, err := getStorageClient(ctx, host, *r.cfg.Storage, r.set.ID)
		if err != nil {
			db.Close()
			return fmt.Errorf("db2luwreceiver: %w", err)
		}
		r.storage = store
	}

	if r.logs != nil && r.cfg.Logs.QueryPlans {
		if err := setupExplainTables(ctx, db); err != nil {
			db.Close()
			return fmt.Errorf("db2luwreceiver: logs.query_plans: create EXPLAIN tables: %w", err)
		}
	}

	scrapeCtx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel

	if r.metric != nil {
		if r.cfg.Metrics.Database {
			r.startScrapeLoop(scrapeCtx, "database", scrapeDatabaseMetrics)
		}
		if r.cfg.Metrics.Log {
			r.startScrapeLoop(scrapeCtx, "log", scrapeLogMetrics)
		}
		if r.cfg.Metrics.Bufferpool {
			r.startScrapeLoop(scrapeCtx, "bufferpool", scrapeBufferpoolMetrics)
		}
		if r.cfg.Metrics.Tablespace {
			r.startScrapeLoop(scrapeCtx, "tablespace", scrapeTablespaceMetrics)
		}
		if r.cfg.Metrics.Table {
			r.startScrapeLoop(scrapeCtx, "table", scrapeTableMetrics)
		}
		if r.cfg.Metrics.Index {
			r.startScrapeLoop(scrapeCtx, "index", scrapeIndexMetrics)
		}
		if r.cfg.Metrics.Backup {
			r.startScrapeLoop(scrapeCtx, "backup", scrapeBackupMetrics)
		}
		if r.cfg.Metrics.Queries {
			r.startScrapeLoop(scrapeCtx, "queries", scrapeQueriesMetrics)
		}
	}

	if r.logs != nil && r.cfg.Logs.DB2Diag {
		r.startDB2DiagPollLoop(scrapeCtx)
	}
	if r.logs != nil && r.cfg.Logs.QueryPlans {
		r.startQueryPlansPollLoop(scrapeCtx)
	}
	if r.logs != nil && r.cfg.Logs.DB2Audit {
		r.startDB2AuditPollLoop(scrapeCtx)
	}
	if r.logs != nil && r.cfg.Logs.DB2AuditSecmaint {
		r.startDB2AuditSecmaintPollLoop(scrapeCtx)
	}

	return nil
}

func (r *db2luwReceiver) startScrapeLoop(ctx context.Context, name string, scrape func(context.Context, *sql.DB, pmetric.ScopeMetrics, pcommon.Timestamp, string, string) error) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()

		ticker := time.NewTicker(r.cfg.CollectionInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				md := pmetric.NewMetrics()
				rm := md.ResourceMetrics().AppendEmpty()
				setResourceAttrs(rm.Resource(), r.cfg.Hostname, r.cfg.Database)
				sm := rm.ScopeMetrics().AppendEmpty()
				sm.Scope().SetName("github.com/last9/db2luwreceiver")
				now := pcommon.NewTimestampFromTime(time.Now())

				if err := scrape(ctx, r.db, sm, now, r.cfg.Hostname, r.cfg.Database); err != nil {
					r.set.Logger.Warn("db2luwreceiver: scrape had errors", zap.String("scraper", name), zap.Error(err))
				}
				if sm.Metrics().Len() > 0 {
					if err := r.metric.ConsumeMetrics(ctx, md); err != nil {
						r.set.Logger.Error("db2luwreceiver: failed to forward metrics", zap.String("scraper", name), zap.Error(err))
					}
				}
			}
		}
	}()
}

func (r *db2luwReceiver) startDB2DiagPollLoop(ctx context.Context) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()

		ticker := time.NewTicker(db2diagPollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				ld, newCP, err := pollDB2Diag(ctx, r.db, r.cfg.Hostname, r.cfg.Database, r.storage, 2*time.Minute)
				if err != nil {
					r.set.Logger.Warn("db2luwreceiver: db2diag poll had errors", zap.Error(err))
					continue
				}
				if ld.ResourceLogs().Len() > 0 {
					if err := r.logs.ConsumeLogs(ctx, ld); err != nil {
						r.set.Logger.Error("db2luwreceiver: failed to forward db2diag logs", zap.Error(err))
						continue
					}
				}
				if err := saveDB2DiagCheckpoint(ctx, r.storage, newCP); err != nil {
					r.set.Logger.Error("db2luwreceiver: failed to save db2diag checkpoint", zap.Error(err))
				}
			}
		}
	}()
}

func (r *db2luwReceiver) startDB2AuditPollLoop(ctx context.Context) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()

		ticker := time.NewTicker(r.cfg.CollectionInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				ld, newCP, err := pollDB2Audit(ctx, r.db, r.cfg.Hostname, r.cfg.Database, r.cfg.DB2AuditWorkDir, r.storage, 2*time.Minute)
				if err != nil {
					r.set.Logger.Warn("db2luwreceiver: db2audit poll had errors", zap.Error(err))
					continue
				}
				if ld.ResourceLogs().Len() > 0 {
					if err := r.logs.ConsumeLogs(ctx, ld); err != nil {
						r.set.Logger.Error("db2luwreceiver: failed to forward db2audit logs", zap.Error(err))
						continue
					}
				}
				if err := saveDB2AuditCheckpoint(ctx, r.storage, newCP); err != nil {
					r.set.Logger.Error("db2luwreceiver: failed to save db2audit checkpoint", zap.Error(err))
				}
			}
		}
	}()
}

func (r *db2luwReceiver) startDB2AuditSecmaintPollLoop(ctx context.Context) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()

		ticker := time.NewTicker(r.cfg.CollectionInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				ld, newLast, err := pollDB2AuditSecmaint(ctx, r.db, r.cfg.Hostname, r.cfg.Database, r.storage, 2*time.Minute)
				if err != nil {
					r.set.Logger.Warn("db2luwreceiver: db2audit_secmaint poll had errors", zap.Error(err))
					continue
				}
				if ld.ResourceLogs().Len() > 0 {
					if err := r.logs.ConsumeLogs(ctx, ld); err != nil {
						r.set.Logger.Error("db2luwreceiver: failed to forward db2audit_secmaint logs", zap.Error(err))
						continue
					}
				}
				if err := saveDB2AuditSecmaintCheckpoint(ctx, r.storage, newLast); err != nil {
					r.set.Logger.Error("db2luwreceiver: failed to save db2audit_secmaint checkpoint", zap.Error(err))
				}
			}
		}
	}()
}

func (r *db2luwReceiver) startQueryPlansPollLoop(ctx context.Context) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()

		ticker := time.NewTicker(r.cfg.CollectionInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				ld, err := pollQueryPlans(ctx, r.db, r.cfg.Hostname, r.cfg.Database, r.storage)
				if err != nil {
					r.set.Logger.Warn("db2luwreceiver: query plans poll had errors", zap.Error(err))
					continue
				}
				if ld.ResourceLogs().Len() > 0 {
					if err := r.logs.ConsumeLogs(ctx, ld); err != nil {
						r.set.Logger.Error("db2luwreceiver: failed to forward query plan logs", zap.Error(err))
					}
				}
			}
		}
	}()
}

func (r *db2luwReceiver) Shutdown(_ context.Context) error {
	if r.cancel != nil {
		r.cancel()
		r.wg.Wait()
	}
	if r.db != nil {
		return r.db.Close()
	}
	return nil
}
