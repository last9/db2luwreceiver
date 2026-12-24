// Copyright (c) Last9, Inc.
// All rights reserved.

// Package db2luwreceiver is a Last9 OTel receiver for standalone Db2
// LUW (Linux/Unix/Windows) — distinct from ibmireceiver, which covers
// Db2 for i on IBM i. Datadog treats these as two separate checks
// (ibm_i vs ibm_db2, confirmed via its own docs: ibm_db2 explicitly
// does not support IBM i as an OS), and neither platform shares a
// host-metrics code path with the other (IBM i host metrics come
// from QSYS2.* views with no Linux/Unix/Windows equivalent; a Db2 LUW
// host's OS metrics compose with the stock OTel hostmetrics receiver,
// not custom code here), so this is a separate receiver rather than
// an addition to ibmireceiver.
package db2luwreceiver

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/receiver"
)

const typeStr = "db2luw"

func NewFactory() receiver.Factory {
	return receiver.NewFactory(
		component.MustNewType(typeStr),
		createDefaultConfig,
		receiver.WithMetrics(createMetricsReceiver, component.StabilityLevelAlpha),
		receiver.WithLogs(createLogsReceiver, component.StabilityLevelAlpha),
	)
}

func createDefaultConfig() component.Config {
	return &Config{
		CollectionInterval: 60 * time.Second,
		Metrics: MetricsConfig{
			Database:   true,
			Bufferpool: true,
			Tablespace: true,
			Log:        true,
			Table:      true,
			Index:      true,
			Backup:     true,
			Queries:    false, // needs an extra grant; opt-in, see MetricsConfig.Queries
		},
		Logs: LogsConfig{
			DB2Diag:    false, // extra log volume; opt-in
			QueryPlans: false, // writes to SYSTOOLS.EXPLAIN_*; opt-in
			DB2Audit:   false, // needs db2audit enabled + same-host exec; opt-in
		},
	}
}

func createMetricsReceiver(
	ctx context.Context,
	set receiver.Settings,
	cfg component.Config,
	next consumer.Metrics,
) (receiver.Metrics, error) {
	rCfg := cfg.(*Config)
	return newReceiver(set, rCfg, next, nil), nil
}

func createLogsReceiver(
	ctx context.Context,
	set receiver.Settings,
	cfg component.Config,
	next consumer.Logs,
) (receiver.Logs, error) {
	rCfg := cfg.(*Config)
	return newReceiver(set, rCfg, nil, next), nil
}
