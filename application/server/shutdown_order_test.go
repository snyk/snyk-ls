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

package server

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/domain/ide/treeview"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/internal/concurrency"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/notification"
	er "github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
)

func newShutdownTestContext(t *testing.T, engine workflow.Engine, n notification.Notifier) context.Context {
	t.Helper()
	ctx := ctx2.NewContextWithLogger(t.Context(), engine.GetLogger())
	return ctx2.NewContextWithDependencies(ctx, map[string]any{
		ctx2.DepNotifier:      n,
		ctx2.DepErrorReporter: er.NewTestErrorReporter(engine),
	})
}

func newTestTreeEmitter(t *testing.T, conf configuration.Configuration, logger *zerolog.Logger) (*treeview.TreeScanStateEmitter, <-chan types.TreeView) {
	t.Helper()
	treeNotif := notification.NewNotifier()
	treeSent := make(chan types.TreeView, 10)
	treeNotif.CreateListener(func(params any) {
		if tv, ok := params.(types.TreeView); ok {
			treeSent <- tv
		}
	})
	t.Cleanup(treeNotif.DisposeListener)

	treeEmitter, err := treeview.NewTreeScanStateEmitter(conf, logger, treeNotif)
	require.NoError(t, err)
	t.Cleanup(treeEmitter.Dispose)
	return treeEmitter, treeSent
}

// Shutdown must cancel the writers before it stops the reader: scanners send to
// the progress channel with an unguarded write, so stopping the listener while
// scans are still in flight leaves only the channel buffer between a scan and a
// permanent block.
func Test_Shutdown_CancelsScansBeforeStoppingProgressListener(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctx := newShutdownTestContext(t, engine, notification.NewNotifier())

	progressStopChan := make(chan bool, 1)
	listenerStoppedFirst := false
	scanCanceled := false
	scanCancel := func() {
		scanCanceled = true
		listenerStoppedFirst = len(progressStopChan) > 0
	}

	require.NoError(t, shutdown(ctx, engine.GetConfiguration(), progressStopChan, scanCancel, nil, &concurrency.TaskGroup{}))

	require.True(t, scanCanceled, "shutdown must cancel the scan context")
	assert.False(t, listenerStoppedFirst,
		"in-flight scans must be canceled BEFORE the progress listener is stopped, otherwise a scan can block forever on a full progress channel")
	assert.Len(t, progressStopChan, 1, "the progress listener must still be stopped")
}

type disposeHookNotifier struct {
	notification.Notifier
	onDispose func()
}

func (n *disposeHookNotifier) DisposeListener() {
	if n.onDispose != nil {
		n.onDispose()
	}
	n.Notifier.DisposeListener()
}

func Test_Shutdown_DisposesTreeEmitter(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	treeEmitter, treeSent := newTestTreeEmitter(t, conf, engine.GetLogger())

	treeEmitter.Emit(scanstates.StateSnapshot{})
	testsupport.RequireEventuallyReceive(t, treeSent, 2*time.Second, time.Millisecond, "treeEmitter did not emit before shutdown")

	disposeListenerCalled := false
	shutdownNotif := &disposeHookNotifier{
		Notifier: notification.NewNotifier(),
		onDispose: func() {
			disposeListenerCalled = true
			treeEmitter.Emit(scanstates.StateSnapshot{})
			testsupport.RequireNeverReceive(t, treeSent, 50*time.Millisecond, time.Millisecond,
				"treeEmitter must already be disposed before notifier.DisposeListener()")
		},
	}

	ctx := newShutdownTestContext(t, engine, shutdownNotif)

	require.NoError(t, shutdown(ctx, conf, make(chan bool, 1), func() {}, treeEmitter, &concurrency.TaskGroup{}))
	require.True(t, disposeListenerCalled)
}

type blockingWatcherStorage struct {
	configuration.Storage
	scanCanceled       *atomic.Bool
	canceledBeforeWait atomic.Bool
	waitEntered        chan struct{}
	release            chan struct{}
	waitCompleted      atomic.Bool
}

func (s *blockingWatcherStorage) StopAndWaitForWatchers(_ time.Duration) bool {
	s.canceledBeforeWait.Store(s.scanCanceled.Load())
	close(s.waitEntered)
	<-s.release
	s.waitCompleted.Store(true)
	return true
}

func Test_Shutdown_AwaitsStorageWatchersAfterCancelBeforeDispose(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	treeEmitter, treeSent := newTestTreeEmitter(t, conf, engine.GetLogger())

	var scanCanceled atomic.Bool
	fakeStorage := &blockingWatcherStorage{
		Storage:      conf.GetStorage(),
		scanCanceled: &scanCanceled,
		waitEntered:  make(chan struct{}),
		release:      make(chan struct{}),
	}
	conf.SetStorage(fakeStorage)

	var disposeListenerCalled atomic.Bool
	shutdownNotif := &disposeHookNotifier{
		Notifier: notification.NewNotifier(),
		onDispose: func() {
			disposeListenerCalled.Store(true)
		},
	}

	ctx := newShutdownTestContext(t, engine, shutdownNotif)

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- shutdown(ctx, conf, make(chan bool, 1), func() { scanCanceled.Store(true) }, treeEmitter, &concurrency.TaskGroup{})
	}()

	testsupport.RequireEventuallyClosed(t, fakeStorage.waitEntered, 5*time.Second, time.Millisecond, "shutdown did not await storage watchers")
	require.True(t, fakeStorage.canceledBeforeWait.Load(), "scanCancel must run before StopAndWaitForWatchers")
	testsupport.RequireNeverReceive(t, shutdownDone, 20*time.Millisecond, time.Millisecond, "shutdown returned while storage watchers were still draining")
	require.False(t, disposeListenerCalled.Load(), "notifier.DisposeListener must not run before storage watchers drain")

	treeEmitter.Emit(scanstates.StateSnapshot{})
	testsupport.RequireEventuallyReceive(t, treeSent, 2*time.Second, time.Millisecond, "treeEmitter must not be disposed before storage watchers drain")

	close(fakeStorage.release)

	err := testsupport.RequireEventuallyReceive(t, shutdownDone, 5*time.Second, time.Millisecond, "shutdown did not return after storage watchers drained")
	require.NoError(t, err)
	require.True(t, fakeStorage.waitCompleted.Load())
	require.True(t, disposeListenerCalled.Load())
}

func Test_Shutdown_AwaitsBackgroundTasksAfterCancelBeforeDispose(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	treeEmitter, treeSent := newTestTreeEmitter(t, conf, engine.GetLogger())

	var bgTasks concurrency.TaskGroup
	taskStarted := make(chan struct{})
	taskRelease := make(chan struct{})
	var taskFinished atomic.Bool
	require.True(t, bgTasks.Go(func() {
		close(taskStarted)
		<-taskRelease
		taskFinished.Store(true)
	}))
	testsupport.RequireEventuallyClosed(t, taskStarted, 5*time.Second, time.Millisecond, "background task did not start")

	scanCanceledCh := make(chan struct{})
	var disposeListenerCalled atomic.Bool
	shutdownNotif := &disposeHookNotifier{
		Notifier: notification.NewNotifier(),
		onDispose: func() {
			disposeListenerCalled.Store(true)
		},
	}

	ctx := newShutdownTestContext(t, engine, shutdownNotif)

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- shutdown(ctx, conf, make(chan bool, 1), func() { close(scanCanceledCh) }, treeEmitter, &bgTasks)
	}()

	testsupport.RequireEventuallyClosed(t, scanCanceledCh, 5*time.Second, time.Millisecond, "scanCancel must run before bgTasks finishes draining")
	testsupport.RequireNeverReceive(t, shutdownDone, 20*time.Millisecond, time.Millisecond, "shutdown returned while bgTasks were still draining")
	require.False(t, disposeListenerCalled.Load(), "notifier.DisposeListener must not run before bgTasks drains")

	treeEmitter.Emit(scanstates.StateSnapshot{})
	testsupport.RequireEventuallyReceive(t, treeSent, 2*time.Second, time.Millisecond, "treeEmitter must not be disposed before bgTasks drains")

	close(taskRelease)

	err := testsupport.RequireEventuallyReceive(t, shutdownDone, 5*time.Second, time.Millisecond, "shutdown did not return after bgTasks drained")
	require.NoError(t, err)
	require.True(t, taskFinished.Load())
	require.True(t, disposeListenerCalled.Load())
}

type nonLauncherWorkspace struct {
	types.Workspace
}

type blockingScanFolder struct {
	types.Folder
	started     chan struct{}
	release     chan struct{}
	called      chan struct{}
	startOnce   sync.Once
	releaseOnce sync.Once
	finished    atomic.Bool
}

func newBlockingScanFolder() *blockingScanFolder {
	return &blockingScanFolder{
		started: make(chan struct{}),
		release: make(chan struct{}),
		called:  make(chan struct{}, 4),
	}
}

func (f *blockingScanFolder) closeRelease() {
	f.releaseOnce.Do(func() { close(f.release) })
}

func (f *blockingScanFolder) ScanFolder(_ context.Context) {
	f.runScan()
}

func (f *blockingScanFolder) ScanFile(_ context.Context, _ types.FilePath) {
	f.runScan()
}

func (f *blockingScanFolder) runScan() {
	select {
	case f.called <- struct{}{}:
	default:
	}
	f.startOnce.Do(func() { close(f.started) })
	<-f.release
	f.finished.Store(true)
}

func Test_LaunchFolderAndFileScan_SkipWhenContextCanceled(t *testing.T) {
	t.Run("canceled context skips fallback launch", func(t *testing.T) {
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		folder := newBlockingScanFolder()
		folder.closeRelease()
		ws := nonLauncherWorkspace{}

		var bgTasks concurrency.TaskGroup
		launchFolderScan(canceledCtx, ws, &bgTasks, folder)
		launchFileScan(canceledCtx, ws, &bgTasks, folder, "main.go")

		require.True(t, bgTasks.StopAndWait(time.Second), "canceled context must not enqueue fallback scan tasks")
		testsupport.RequireNeverReceive(t, folder.called, 50*time.Millisecond, time.Millisecond, "canceled context must not invoke folder scan")
	})

	t.Run("nil guards do not panic", func(t *testing.T) {
		folder := newBlockingScanFolder()
		folder.closeRelease()
		ws := nonLauncherWorkspace{}
		var bgTasks concurrency.TaskGroup

		require.NotPanics(t, func() {
			launchFolderScan(t.Context(), ws, &bgTasks, nil)
			launchFolderScan(nil, ws, &bgTasks, folder) //nolint:staticcheck // testing nil context guard
			launchFolderScan(t.Context(), ws, nil, folder)
			launchFileScan(t.Context(), ws, &bgTasks, nil, "main.go")
			launchFileScan(nil, ws, &bgTasks, folder, "main.go") //nolint:staticcheck // testing nil context guard
			launchFileScan(t.Context(), ws, nil, folder, "main.go")
		})
		require.True(t, bgTasks.StopAndWait(time.Second))
		testsupport.RequireNeverReceive(t, folder.called, 50*time.Millisecond, time.Millisecond, "nil guards must not invoke folder scan")
	})

	tests := []struct {
		name   string
		launch func(ctx context.Context, ws types.Workspace, bgTasks *concurrency.TaskGroup, folder types.Folder)
	}{
		{
			name: "active context tracks fallback launchFolderScan in bgTasks",
			launch: func(ctx context.Context, ws types.Workspace, bgTasks *concurrency.TaskGroup, folder types.Folder) {
				launchFolderScan(ctx, ws, bgTasks, folder)
			},
		},
		{
			name: "active context tracks fallback launchFileScan in bgTasks",
			launch: func(ctx context.Context, ws types.Workspace, bgTasks *concurrency.TaskGroup, folder types.Folder) {
				launchFileScan(ctx, ws, bgTasks, folder, "main.go")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			folder := newBlockingScanFolder()
			defer folder.closeRelease()
			ws := nonLauncherWorkspace{}

			var bgTasks concurrency.TaskGroup
			tt.launch(t.Context(), ws, &bgTasks, folder)

			testsupport.RequireEventuallyClosed(t, folder.started, 5*time.Second, time.Millisecond, "fallback scan did not start")

			waitResult := make(chan bool, 1)
			go func() {
				waitResult <- bgTasks.StopAndWait(5 * time.Second)
			}()

			testsupport.RequireNeverReceive(t, waitResult, 20*time.Millisecond, time.Millisecond, "bgTasks.StopAndWait returned before fallback scan completed")
			require.False(t, folder.finished.Load())

			folder.closeRelease()

			got := testsupport.RequireEventuallyReceive(t, waitResult, 5*time.Second, time.Millisecond, "bgTasks.StopAndWait did not return after fallback scan completed")
			require.True(t, got)
			require.True(t, folder.finished.Load())
		})
	}
}
