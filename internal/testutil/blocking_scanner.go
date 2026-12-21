/*
 * © 2026 Snyk Limited
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package testutil

import (
	"context"
	"sync"

	"github.com/snyk/snyk-ls/internal/types"
)

// BlockingTestScanner is a test scanner whose Scan blocks until Release is closed.
// It implements domain/snyk/scanner.Scanner without importing that package.
type BlockingTestScanner struct {
	Started     chan struct{}
	Release     chan struct{}
	Called      chan struct{}
	startOnce   sync.Once
	releaseOnce sync.Once
	mu          sync.Mutex
	returned    bool
	lastCtx     context.Context
}

func NewBlockingTestScanner() *BlockingTestScanner {
	return &BlockingTestScanner{
		Started: make(chan struct{}),
		Release: make(chan struct{}),
		Called:  make(chan struct{}, 4),
	}
}

func (s *BlockingTestScanner) Init(_ context.Context) error { return nil }

func (s *BlockingTestScanner) RegisterCancelCallback(_ types.FilePath, _ func()) {}

func (s *BlockingTestScanner) CloseRelease() {
	s.releaseOnce.Do(func() { close(s.Release) })
}

func (s *BlockingTestScanner) Scan(ctx context.Context, _ types.FilePath, _ types.ScanResultProcessor, _ types.PostAction) {
	s.mu.Lock()
	s.lastCtx = ctx
	s.mu.Unlock()
	select {
	case s.Called <- struct{}{}:
	default:
	}
	s.startOnce.Do(func() { close(s.Started) })
	<-s.Release
	s.mu.Lock()
	s.returned = true
	s.mu.Unlock()
}

func (s *BlockingTestScanner) HasReturned() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.returned
}

func (s *BlockingTestScanner) LastCtx() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastCtx
}
