// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"database/sql"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

// serviceName is the service.name every metric and log this receiver
// emits carries, matching ibmireceiver's own ibm_host convention so a
// mixed-stack customer gets one consistent naming pattern across both
// receivers.
const serviceName = "db2luw_host"

// setResourceAttrs applies host.name, db2.database_name and
// service.name — the resource attributes every scraper in this
// receiver emits. db2.database_name matters here in a way it doesn't
// for ibmireceiver: a single Db2 LUW host can run several distinct
// databases, each with its own bufferpools/tablespaces/locks, so
// host.name alone would conflate them.
func setResourceAttrs(res pcommon.Resource, hostname, database string) {
	res.Attributes().PutStr("host.name", hostname)
	res.Attributes().PutStr("db2.database_name", database)
	res.Attributes().PutStr("service.name", serviceName)
}

// nullOr returns s.String if valid, else fallback.
func nullOr(s sql.NullString, fallback string) string {
	if s.Valid {
		return s.String
	}
	return fallback
}
