// Copyright (c) Last9, Inc.
// All rights reserved.

// Package driver wraps database/sql with the one pure-Go Db2 LUW
// driver this receiver ships with (github.com/go-db2/go-db2, DRDA
// protocol, no cgo). Unlike ibmireceiver's driver package, there is no
// second (ODBC/cgo) implementation to abstract over here: go-db2 is
// already a database/sql driver, so this package only builds the DSN
// and opens the *sql.DB — it does not define its own Conn/Rows
// interfaces.
package driver

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"time"

	_ "github.com/go-db2/go-db2"
)

// Config is the connection configuration for a Db2 LUW instance.
type Config struct {
	// Hostname is the Db2 LUW server's hostname or IP address.
	Hostname string

	// Port is the Db2 instance's listener port. 50000 is Db2's
	// documented default (confirmed live against the Community
	// Edition container, which also uses it) when unset.
	Port int

	// Database is the database name to connect to (Db2 LUW requires
	// connecting to one specific database, unlike IBM i's single
	// system-wide Db2 for i).
	Database string

	Username string
	Password string

	// DisableTLS connects over plain TCP instead of SSL. Default false
	// (TLS required). Community Edition's default container config has
	// no SSL listener configured at all (confirmed live), so local
	// development needs this set true; a production instance should
	// leave it false once SSL is configured.
	DisableTLS bool

	ConnectTimeout time.Duration
}

// Open connects to the configured Db2 LUW database and verifies the
// connection with a Ping before returning.
func Open(ctx context.Context, cfg Config) (*sql.DB, error) {
	port := cfg.Port
	if port == 0 {
		port = 50000
	}

	q := url.Values{}
	if cfg.DisableTLS {
		q.Set("ssl", "false")
		// go-db2 refuses a plaintext password over a non-SSL
		// connection unless this is set explicitly (confirmed live:
		// without it, Open succeeds but Ping fails with an auth
		// error against the same credentials that work with it set).
		q.Set("allow_plaintext_auth", "true")
	}
	dsn := fmt.Sprintf("db2://%s:%s@%s:%d/%s?%s",
		url.QueryEscape(cfg.Username), url.QueryEscape(cfg.Password),
		cfg.Hostname, port, cfg.Database, q.Encode())

	db, err := sql.Open("db2", dsn)
	if err != nil {
		return nil, fmt.Errorf("db2luwreceiver: open: %w", err)
	}

	timeout := cfg.ConnectTimeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, fmt.Errorf("db2luwreceiver: ping %s:%d/%s: %w", cfg.Hostname, port, cfg.Database, err)
	}

	// MON_GET_* queries and db2diag.log tailing are both lightweight
	// and infrequent (collection_interval-gated); one connection
	// avoids unbounded pool growth against a database that may itself
	// be under load from the application it's monitoring. Matches
	// ibmireceiver's own single-connection choice (driver/driver.go's
	// Conn interface wraps exactly one connection, not a pool).
	db.SetMaxOpenConns(1)

	return db, nil
}
