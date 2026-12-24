// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"
	"fmt"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension/experimental/storage"
)

// getStorageClient looks up the file_storage extension named by
// cfg.Storage and returns a client scoped to this receiver, so the
// db2diag poller's checkpoint survives a collector restart.
func getStorageClient(ctx context.Context, host component.Host, storageID component.ID, receiverID component.ID) (storage.Client, error) {
	ext, ok := host.GetExtensions()[storageID]
	if !ok {
		return nil, fmt.Errorf("db2luwreceiver: storage extension %q not found", storageID)
	}
	se, ok := ext.(storage.Extension)
	if !ok {
		return nil, fmt.Errorf("db2luwreceiver: extension %q is not a storage extension", storageID)
	}
	return se.GetClient(ctx, component.KindReceiver, receiverID, "")
}
