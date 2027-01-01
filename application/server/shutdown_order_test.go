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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/domain/ide/treeview"
	"github.com/snyk/snyk-ls/domain/ide/workspace"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/domain/snyk/persistence"
	"github.com/snyk/snyk-ls/domain/snyk/scanner"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/internal/concurrency"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/notification"
	er "github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/observability/performance"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/testutil/workspaceutil"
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

type gatingTreeNotifier struct {
	notification.Notifier
	mu                  sync.Mutex
	disposed            bool
	sentBeforeDispose   []types.TreeView
	sentAfterDispose    []types.TreeView
	treeSent            chan struct{}
	scanningSendStarted chan struct{}
	releaseScanningSend chan struct{}
	startOnce           sync.Once
	releaseOnce         sync.Once
}

func newGatingTreeNotifier() *gatingTreeNotifier {
	return &gatingTreeNotifier{
		// Use NewNotifier rather than NewMockNotifier because MockNotifier.DisposeListener panics.
		Notifier:            notification.NewNotifier(),
		treeSent:            make(chan struct{}, 16),
		scanningSendStarted: make(chan struct{}),
		releaseScanningSend: make(chan struct{}),
	}
}

func (n *gatingTreeNotifier) release() {
	n.releaseOnce.Do(func() { close(n.releaseScanningSend) })
}

func (n *gatingTreeNotifier) resetRecorded() {
	n.mu.Lock()
	n.sentBeforeDispose = nil
	n.sentAfterDispose = nil
	n.mu.Unlock()
}

func (n *gatingTreeNotifier) DisposeListener() {
	n.mu.Lock()
	n.disposed = true
	n.mu.Unlock()
	n.Notifier.DisposeListener()
}

func (n *gatingTreeNotifier) isDisposed() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.disposed
}

func (n *gatingTreeNotifier) Send(msg any) {
	if tv, ok := msg.(types.TreeView); ok {
		if strings.Contains(tv.TreeViewHtml, "Scanning...") {
			n.startOnce.Do(func() { close(n.scanningSendStarted) })
			<-n.releaseScanningSend
		}
		n.mu.Lock()
		if n.disposed {
			n.sentAfterDispose = append(n.sentAfterDispose, tv)
		} else {
			n.sentBeforeDispose = append(n.sentBeforeDispose, tv)
		}
		n.mu.Unlock()
		select {
		case n.treeSent <- struct{}{}:
		default:
		}
	}
	n.Notifier.Send(msg)
}

func (n *gatingTreeNotifier) getSentBeforeDispose() []types.TreeView {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]types.TreeView, len(n.sentBeforeDispose))
	copy(out, n.sentBeforeDispose)
	return out
}

func (n *gatingTreeNotifier) getSentAfterDispose() []types.TreeView {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]types.TreeView, len(n.sentAfterDispose))
	copy(out, n.sentAfterDispose)
	return out
}

type blockingScanStateEmitter struct {
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	started   chan struct{}
	release   chan struct{}
	startOnce sync.Once
}

func newBlockingScanStateEmitter() *blockingScanStateEmitter {
	return &blockingScanStateEmitter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (e *blockingScanStateEmitter) Emit(_ scanstates.StateSnapshot) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()

	e.startOnce.Do(func() { close(e.started) })
	<-e.release
}

func (e *blockingScanStateEmitter) releaseAndWait() {
	e.mu.Lock()
	if !e.closed {
		e.closed = true
		close(e.release)
	}
	e.mu.Unlock()
	e.wg.Wait()
}

type immediateExitScanScanner struct {
	*scanner.TestScanner
	agg         scanstates.Aggregator
	scanStarted chan struct{}
	scanExited  chan struct{}
	release     chan struct{}
	startOnce   sync.Once
	exitOnce    sync.Once
	releaseOnce sync.Once
}

func newImmediateExitScanScanner(agg scanstates.Aggregator) *immediateExitScanScanner {
	return &immediateExitScanScanner{
		TestScanner: scanner.NewTestScanner(),
		agg:         agg,
		scanStarted: make(chan struct{}),
		scanExited:  make(chan struct{}),
		release:     make(chan struct{}),
	}
}

func (s *immediateExitScanScanner) closeRelease() {
	s.releaseOnce.Do(func() { close(s.release) })
}

func (s *immediateExitScanScanner) Scan(ctx context.Context, path types.FilePath, _ types.ScanResultProcessor, postAction types.PostAction) {
	defer s.exitOnce.Do(func() { close(s.scanExited) })
	defer func() {
		if postAction != nil {
			postAction()
		}
	}()

	s.agg.SetScanInProgress(path, product.ProductCode, false)
	s.startOnce.Do(func() { close(s.scanStarted) })

	select {
	case <-ctx.Done():
		s.agg.SetScanDone(path, product.ProductCode, false, nil)
	case <-s.release:
	}
}

func Test_Shutdown_FlushesFinalPostScanTreeViewBeforeNotifierDispose(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	types.SetGlobalUser(conf, types.SettingSnykCodeEnabled, true)
	resolver := testutil.DefaultConfigResolver(engine)

	gatingNotif := newGatingTreeNotifier()

	treeEmitter, err := treeview.NewTreeScanStateEmitter(conf, engine.GetLogger(), gatingNotif)
	require.NoError(t, err)
	t.Cleanup(func() {
		gatingNotif.release()
		treeEmitter.Dispose()
	})

	blockingSibling := newBlockingScanStateEmitter()
	t.Cleanup(blockingSibling.releaseAndWait)

	compositeEmitter := scanstates.NewCompositeEmitter(treeEmitter, scanstates.NewAsyncEmitter(blockingSibling))
	agg := scanstates.NewScanStateAggregator(conf, engine.GetLogger(), compositeEmitter, resolver, engine)

	sc := newImmediateExitScanScanner(agg)

	ffSvc := featureflag.NewFakeService()
	ws := workspace.New(
		conf, engine.GetLogger(), performance.NewInstrumentor(), sc,
		nil, scanner.NewMockScanNotifier(), gatingNotif, persistence.NewNopScanPersister(),
		agg, ffSvc, resolver, engine,
	)
	config.SetWorkspace(conf, ws)
	t.Cleanup(func() {
		sc.closeRelease()
		ws.StopAndWaitForScans(2 * time.Second)
	})

	folderPath := types.PathKey(types.FilePath(t.TempDir()))
	folder := workspace.NewFolder(
		conf, engine.GetLogger(), folderPath, "flush-folder", sc,
		nil, scanner.NewMockScanNotifier(), gatingNotif, persistence.NewNopScanPersister(),
		agg, ffSvc, resolver, engine,
	)
	ws.AddFolder(folder)

	// Drain the initial folder-registration TreeView before starting the scan so sent[0] is the scan's Scanning... render.
	agg.AddNewFolder(folderPath)
	testsupport.RequireEventuallyClosed(t, blockingSibling.started, 5*time.Second, time.Millisecond, "async sibling did not start")
	testsupport.RequireEventuallyReceive(t, gatingNotif.treeSent, 5*time.Second, time.Millisecond, "initial folder TreeView was not emitted")
	gatingNotif.resetRecorded()

	scanCtx, scanCancel := context.WithCancel(t.Context())
	t.Cleanup(scanCancel)
	ws.ScanFolder(scanCtx, folder)

	testsupport.RequireEventuallyClosed(t, sc.scanStarted, 5*time.Second, time.Millisecond, "scan never started")
	testsupport.RequireEventuallyClosed(t, gatingNotif.scanningSendStarted, 5*time.Second, time.Millisecond, "in-flight Scanning... render never reached notifier.Send")

	ctx := newShutdownTestContext(t, engine, gatingNotif)
	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- shutdown(ctx, conf, make(chan bool, 1), scanCancel, treeEmitter, &concurrency.TaskGroup{})
	}()

	testsupport.RequireEventuallyClosed(t, sc.scanExited, 5*time.Second, time.Millisecond, "scan did not exit on shutdown cancellation")
	testsupport.RequireNeverReceive(t, shutdownDone, 20*time.Millisecond, time.Millisecond, "shutdown returned while tree view render was still in flight")

	gatingNotif.release()

	shutdownErr := testsupport.RequireEventuallyReceive(t, shutdownDone, 5*time.Second, time.Millisecond, "shutdown did not return after tree view render unblocked")
	require.NoError(t, shutdownErr)

	require.True(t, gatingNotif.isDisposed(), "notifier.DisposeListener() must be called during shutdown")
	require.Empty(t, gatingNotif.getSentAfterDispose(), "no TreeView notifications may be sent after notifier.DisposeListener()")
	sent := gatingNotif.getSentBeforeDispose()
	require.Len(t, sent, 2, "expected both in-flight Scanning... and flushed post-scan TreeView notifications before notifier disposal")
	assert.Contains(t, sent[0].TreeViewHtml, "Scanning...")
	assert.Contains(t, sent[1].TreeViewHtml, `<span class="tree-label">No issues found</span>`)
	assert.NotContains(t, sent[1].TreeViewHtml, "Scanning...")
	assert.Equal(t, 0, sent[1].TotalIssues)
}

func Test_Shutdown_DoesNotFlushQueuedTreeViewAfterDrainTimeout(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	types.SetGlobalUser(conf, types.SettingSnykCodeEnabled, true)

	folderPath := types.FilePath(t.TempDir())
	workspaceutil.SetupWorkspace(t, engine, folderPath)
	folderKey := types.PathKey(folderPath)

	gatingNotif := newGatingTreeNotifier()

	treeEmitter, err := treeview.NewTreeScanStateEmitter(conf, engine.GetLogger(), gatingNotif)
	require.NoError(t, err)
	t.Cleanup(func() {
		gatingNotif.release()
		assert.True(t, treeEmitter.DisposeWithTimeout(5*time.Second))
	})

	treeEmitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: true,
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			folderKey: {product.ProductCode: true},
		},
	})
	testsupport.RequireEventuallyClosed(t, gatingNotif.scanningSendStarted, 5*time.Second, time.Millisecond, "in-flight Scanning... render never reached notifier.Send")

	// Queue a second snapshot while the first render is stuck in notifier.Send.
	treeEmitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: false,
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			folderKey: {product.ProductCode: false},
		},
	})

	ctx := newShutdownTestContext(t, engine, gatingNotif)
	require.NoError(t, shutdown(ctx, conf, make(chan bool, 1), func() {}, treeEmitter, &concurrency.TaskGroup{}))
	require.True(t, gatingNotif.isDisposed(), "notifier.DisposeListener() must be called after drain timeout")

	gatingNotif.release()
	require.True(t, treeEmitter.DisposeWithTimeout(5*time.Second), "renderLoop did not exit after in-flight send was released")

	require.Empty(t, gatingNotif.getSentBeforeDispose(), "no TreeView should have completed sending before notifier disposal")
	sentAfter := gatingNotif.getSentAfterDispose()
	require.Len(t, sentAfter, 1, "only the already in-flight send may complete after drain timeout; queued snapshot must not be flushed")
	assert.Contains(t, sentAfter[0].TreeViewHtml, "Scanning...")
}
