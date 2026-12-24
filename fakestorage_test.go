// Copyright (c) Last9, Inc.
// All rights reserved.

package db2luwreceiver

import (
	"context"

	"go.opentelemetry.io/collector/extension/experimental/storage"
)

// fakeStorage is an in-memory storage.Client for testing checkpoint
// round-tripping without touching disk.
type fakeStorage struct {
	data map[string][]byte
}

func newFakeStorage() *fakeStorage {
	return &fakeStorage{data: map[string][]byte{}}
}

func (s *fakeStorage) Get(_ context.Context, key string) ([]byte, error) {
	return s.data[key], nil
}

func (s *fakeStorage) Set(_ context.Context, key string, value []byte) error {
	s.data[key] = value
	return nil
}

func (s *fakeStorage) Delete(_ context.Context, key string) error {
	delete(s.data, key)
	return nil
}

func (s *fakeStorage) Batch(_ context.Context, ops ...storage.Operation) error {
	panic("fakeStorage: Batch not used by db2luwreceiver's pollers")
}

func (s *fakeStorage) Close(_ context.Context) error { return nil }
