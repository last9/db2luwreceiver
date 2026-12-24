// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

func dpAttrs(dp pmetric.NumberDataPoint, hostname, database string, attrs map[string]string) {
	for k, v := range attrs {
		dp.Attributes().PutStr(k, v)
	}
	dp.Attributes().PutStr("host.name", hostname)
	dp.Attributes().PutStr("db2.database_name", database)
}

// addGauge emits a point-in-time value: hit ratios, current counts,
// sizes, utilization percentages — anything meaningful read in
// isolation at one instant, matching ibmireceiver's own convention.
func addGauge(sm pmetric.ScopeMetrics, name, unit string, ts pcommon.Timestamp, value float64, hostname, database string, attrs map[string]string) {
	m := sm.Metrics().AppendEmpty()
	m.SetName(name)
	m.SetUnit(unit)
	dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetTimestamp(ts)
	dp.SetDoubleValue(value)
	dpAttrs(dp, hostname, database, attrs)
}

// addCounter emits a cumulative monotonic Sum: lifetime counters
// (reads, scans, timeouts, deadlocks) where Last9's own rate()/
// increase() derives the per-second value, rather than this receiver
// tracking a previous sample itself.
func addCounter(sm pmetric.ScopeMetrics, name, unit string, ts pcommon.Timestamp, value float64, hostname, database string, attrs map[string]string) {
	m := sm.Metrics().AppendEmpty()
	m.SetName(name)
	m.SetUnit(unit)
	sum := m.SetEmptySum()
	sum.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	sum.SetIsMonotonic(true)
	dp := sum.DataPoints().AppendEmpty()
	dp.SetTimestamp(ts)
	dp.SetDoubleValue(value)
	dpAttrs(dp, hostname, database, attrs)
}
