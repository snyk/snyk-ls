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

package scanstates

import (
	"sync"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
)

type blockingFakeEmitter struct {
	started   chan struct{}
	release   chan struct{}
	received  chan StateSnapshot
	startOnce sync.Once
	once      sync.Once
}

func newBlockingFakeEmitter() *blockingFakeEmitter {
	return &blockingFakeEmitter{
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		received: make(chan StateSnapshot, 1),
	}
}

func (f *blockingFakeEmitter) Emit(state StateSnapshot) {
	f.startOnce.Do(func() { close(f.started) })
	<-f.release
	f.received <- state
}

func (f *blockingFakeEmitter) unblock() {
	f.once.Do(func() { close(f.release) })
}

func TestCompositeEmitter_CallsAllChildren(t *testing.T) {
	testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	emitter1 := NewMockScanStateChangeEmitter(ctrl)
	emitter2 := NewMockScanStateChangeEmitter(ctrl)

	emitter1.EXPECT().Emit(gomock.Any()).Times(1)
	emitter2.EXPECT().Emit(gomock.Any()).Times(1)

	composite := NewCompositeEmitter(emitter1, emitter2)
	composite.Emit(StateSnapshot{})
}

func TestCompositeEmitter_EmitCompletesSynchronouslyAndPreservesOrder(t *testing.T) {
	testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	emitter1 := NewMockScanStateChangeEmitter(ctrl)
	emitter2 := NewMockScanStateChangeEmitter(ctrl)

	type event struct {
		emitter string
		count   int
	}
	var (
		mu     sync.Mutex
		events []event
	)
	record := func(name string, delay time.Duration) func(StateSnapshot) {
		return func(state StateSnapshot) {
			time.Sleep(delay)
			mu.Lock()
			events = append(events, event{emitter: name, count: state.TotalScansCount})
			mu.Unlock()
		}
	}

	emitter1.EXPECT().Emit(gomock.Any()).Do(record("e1", 5*time.Millisecond)).Times(3)
	emitter2.EXPECT().Emit(gomock.Any()).Do(record("e2", 2*time.Millisecond)).Times(3)

	composite := NewCompositeEmitter(emitter1, emitter2)

	for i := 1; i <= 3; i++ {
		composite.Emit(StateSnapshot{TotalScansCount: i})
		mu.Lock()
		gotCount := len(events)
		mu.Unlock()
		require.Equal(t, i*2, gotCount, "Emit must complete all child emitters synchronously before returning")
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []event{
		{emitter: "e1", count: 1},
		{emitter: "e2", count: 1},
		{emitter: "e1", count: 2},
		{emitter: "e2", count: 2},
		{emitter: "e1", count: 3},
		{emitter: "e2", count: 3},
	}, events)
}

func TestCompositeEmitter_EmptyChildren(t *testing.T) {
	testutil.UnitTest(t)
	composite := NewCompositeEmitter()
	// should not panic
	composite.Emit(StateSnapshot{})
}

func TestAsyncEmitter_DoesNotBlockCaller(t *testing.T) {
	testutil.UnitTest(t)
	blocking := newBlockingFakeEmitter()
	t.Cleanup(blocking.unblock)

	want := StateSnapshot{TotalScansCount: 7, AnyScanInProgressWorkingDirectory: true}
	async := NewAsyncEmitter(blocking)

	emitDone := make(chan struct{})
	go func() {
		async.Emit(want)
		close(emitDone)
	}()

	testsupport.RequireEventuallyClosed(t, emitDone, time.Second, time.Millisecond, "AsyncEmitter.Emit must not block the caller")
	testsupport.RequireEventuallyClosed(t, blocking.started, time.Second, time.Millisecond, "wrapped emitter did not start")
	testsupport.RequireNeverReceive(t, blocking.received, 20*time.Millisecond, time.Millisecond, "wrapped emitter should still be blocked")

	blocking.unblock()

	got := testsupport.RequireEventuallyReceive(t, blocking.received, time.Second, time.Millisecond, "wrapped emitter did not receive snapshot")
	assert.Equal(t, want, got)
}

func TestAsyncEmitter_NilEmitter(t *testing.T) {
	testutil.UnitTest(t)
	require.NotPanics(t, func() {
		NewAsyncEmitter(nil).Emit(StateSnapshot{})
	})
}

func TestCompositeEmitter_SyncChildCompletesWhileAsyncSiblingBlocks(t *testing.T) {
	testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	syncReceived := make(chan StateSnapshot, 1)
	syncChild := NewMockScanStateChangeEmitter(ctrl)
	syncChild.EXPECT().Emit(gomock.Any()).Do(func(state StateSnapshot) {
		syncReceived <- state
	}).Times(1)

	blockingChild := newBlockingFakeEmitter()
	t.Cleanup(blockingChild.unblock)

	want := StateSnapshot{TotalScansCount: 3, AllScansSucceededWorkingDirectory: true}
	composite := NewCompositeEmitter(syncChild, NewAsyncEmitter(blockingChild))

	emitDone := make(chan struct{})
	go func() {
		composite.Emit(want)
		close(emitDone)
	}()

	testsupport.RequireEventuallyClosed(t, emitDone, time.Second, time.Millisecond, "CompositeEmitter.Emit must not block on async sibling")
	gotSync := testsupport.RequireEventuallyReceive(t, syncReceived, 0, time.Millisecond, "sync child must complete before Emit returns")
	assert.Equal(t, want, gotSync)

	testsupport.RequireEventuallyClosed(t, blockingChild.started, time.Second, time.Millisecond, "async sibling did not start")
	testsupport.RequireNeverReceive(t, blockingChild.received, 20*time.Millisecond, time.Millisecond, "async sibling should still be blocked")

	blockingChild.unblock()

	gotAsync := testsupport.RequireEventuallyReceive(t, blockingChild.received, time.Second, time.Millisecond, "async sibling did not receive snapshot")
	assert.Equal(t, want, gotAsync)
}
