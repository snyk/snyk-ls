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

// Tests for background-init goroutine lifecycle.
//
// The blocking scanner Init + folder handling + first scan run in a background
// goroutine so the initialized handler returns promptly and does not hold a
// dispatch worker. That async move introduced two lifecycle gaps these tests
// exercise:
//
//   1. The goroutine ran with no panic recovery. The same work previously ran inside
//      the handler call stack, which withContext wraps with recover(); a panic there
//      now escapes an unrecovered goroutine and the Go runtime terminates the whole
//      server.
//
//   2. The goroutine ran on an uncancellable context.Background() and `shutdown` neither
//      canceled nor awaited it. If the IDE closes during the (up to ~60s) failing-refresh
//      init window, shutdown disposes the notifier/tree-emitter/timers while the goroutine
//      is still mid-init, then the goroutine proceeds into HandleFolders/ScanWorkspace
//      against disposed state → use-after-dispose.

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/server"
	sglsp "github.com/sourcegraph/go-lsp"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/domain/ide/workspace"
	"github.com/snyk/snyk-ls/domain/snyk/scanner"
	"github.com/snyk/snyk-ls/internal/observability/performance"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
)

// lifecycleScanner records the context handed to Init and blocks in Init until that
// context is canceled (or an explicit release / safety-net timeout). It is a faithful
// stand-in for a scanner whose startup token refresh keeps failing: Init stays in flight
// until something cancels it.
type lifecycleScanner struct {
	*scanner.TestScanner
	blockInit       bool
	initStarted     chan struct{}
	release         chan struct{}
	startOnce       sync.Once
	scanStarted     chan struct{}
	scanStartOnce   sync.Once
	scanCanceled    chan struct{}
	scanCancelOnce  sync.Once
	allowPostAction chan struct{}
	allowScanExit   chan struct{}

	mu           sync.Mutex
	initCtx      context.Context
	initReturned bool
	scanCtx      context.Context
	scanReturned bool
}

func newLifecycleScanner() *lifecycleScanner {
	return &lifecycleScanner{
		TestScanner:     scanner.NewTestScanner(),
		blockInit:       true,
		initStarted:     make(chan struct{}),
		release:         make(chan struct{}),
		scanStarted:     make(chan struct{}),
		scanCanceled:    make(chan struct{}),
		allowPostAction: make(chan struct{}),
		allowScanExit:   make(chan struct{}),
	}
}

func (s *lifecycleScanner) Init(ctx context.Context) error {
	s.mu.Lock()
	s.initCtx = ctx
	s.mu.Unlock()
	s.startOnce.Do(func() { close(s.initStarted) })

	if s.blockInit {
		select {
		case <-ctx.Done():
		case <-s.release:
		case <-time.After(60 * time.Second): // safety net: a test must never hang forever
		}
	}

	s.mu.Lock()
	s.initReturned = true
	s.mu.Unlock()
	return ctx.Err()
}

func (s *lifecycleScanner) Scan(ctx context.Context, _ types.FilePath, _ types.ScanResultProcessor, postAction types.PostAction) {
	s.mu.Lock()
	s.scanCtx = ctx
	s.mu.Unlock()
	s.scanStartOnce.Do(func() { close(s.scanStarted) })

	select {
	case <-ctx.Done():
		s.scanCancelOnce.Do(func() { close(s.scanCanceled) })
	case <-s.release:
		return
	case <-time.After(60 * time.Second):
		return
	}

	select {
	case <-s.allowPostAction:
		if postAction != nil {
			postAction()
		}
	case <-s.release:
		return
	case <-time.After(60 * time.Second):
		return
	}

	select {
	case <-s.allowScanExit:
	case <-s.release:
	case <-time.After(60 * time.Second):
	}

	s.mu.Lock()
	s.scanReturned = true
	s.mu.Unlock()
}

func (s *lifecycleScanner) getInitReturned() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initReturned
}

func (s *lifecycleScanner) getInitCtx() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initCtx
}

func (s *lifecycleScanner) getScanReturned() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scanReturned
}

func (s *lifecycleScanner) getScanCtx() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scanCtx
}

// Test_Shutdown_CancelsAndAwaitsBackgroundInit verifies that shutdown cancels the
// background init context and waits for the goroutine to finish BEFORE it disposes
// the notifier/tree-emitter/timers. The goroutine must run on a cancellable context
// that shutdown cancels; Init must observe the cancellation and return before
// shutdown proceeds to tear down shared state.
func Test_Shutdown_CancelsAndAwaitsBackgroundInit(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	conf := engine.GetConfiguration()

	sc := newLifecycleScanner()
	// Release Init at body exit as a backstop so a RED run (where cancellation never
	// happens) does not leak a goroutine blocked on the 60s safety net.
	defer close(sc.release)

	loc, _, _ := setupServer(t, engine, tokenService, WithRealDI(), WithScanner(sc))
	disableAutoScan(t, conf)

	_, err := loc.Client.Call(t.Context(), "initialize", buildInitParams(t, 1))
	require.NoError(t, err)
	_, err = loc.Client.Call(t.Context(), "initialized", types.InitializedParams{})
	require.NoError(t, err)

	// Wait until the background goroutine is mid-init (Init started, still blocked).
	select {
	case <-sc.initStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("scanner Init never started")
	}
	require.False(t, sc.getInitReturned(),
		"precondition: the background scanner Init should still be blocked mid-init before shutdown")

	// Invoke shutdown while the background init is in flight.
	_, err = loc.Client.Call(t.Context(), "shutdown", nil)
	require.NoError(t, err)

	// Await: by the time shutdown returns, the goroutine must have finished, i.e. Init
	// observed cancellation and returned. If shutdown does not await, Init is still
	// blocked here and this fails.
	require.True(t, sc.getInitReturned(),
		"shutdown must cancel AND await the background init before disposing shared state; "+
			"Init had not returned when shutdown returned")

	// Cancel: the context handed to Init must be a cancellable one that shutdown
	// cancels — not context.Background().
	initCtx := sc.getInitCtx()
	require.NotNil(t, initCtx)
	require.Error(t, initCtx.Err(),
		"the background init must run on a cancellable context that shutdown cancels, not context.Background()")
}

// panicInitScanner panics inside Init to verify that a panic in the background init
// goroutine is recovered, the server survives, and the readiness signal still fires.
type panicInitScanner struct {
	*scanner.TestScanner
}

func (s *panicInitScanner) Init(_ context.Context) error {
	panic("simulated panic in background scanner init")
}

// Test_BackgroundInit_PanicRecovered_ServerSurvives_SignalFires verifies that a panic
// inside the background init goroutine is recovered, the readiness signal still fires
// (so WaitForLspInitialized waiters are released), and the server continues serving
// requests.
func Test_BackgroundInit_PanicRecovered_ServerSurvives_SignalFires(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	conf := engine.GetConfiguration()
	types.NewLspInitializedChannel(conf)

	sc := &panicInitScanner{TestScanner: scanner.NewTestScanner()}
	loc, _, _ := setupServer(t, engine, tokenService, WithRealDI(), WithScanner(sc))
	disableAutoScan(t, conf)

	_, err := loc.Client.Call(t.Context(), "initialize", buildInitParams(t, 1))
	require.NoError(t, err)
	_, err = loc.Client.Call(t.Context(), "initialized", types.InitializedParams{})
	require.NoError(t, err)

	// The readiness signal must fire even though the background init goroutine panicked.
	require.Eventually(t, func() bool {
		return conf.GetBool(types.SettingIsLspInitialized)
	}, 5*time.Second, 10*time.Millisecond,
		"readiness signal must still fire when the background init goroutine panics (recover must fire the signal)")

	// The server must still be alive and serving requests after the recovered panic.
	resp, err := loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.WorkspaceConfigurationCommand,
		Arguments: []any{},
	})
	require.NoError(t, err, "server must survive a recovered background-init panic and keep serving requests")
	var html string
	require.NoError(t, resp.UnmarshalResult(&html))
	require.NotEmpty(t, html)
}

func assertShutdownCancelsAndAwaitsScan(t *testing.T, loc server.Local, recorder *testsupport.JsonRPCRecorder, sc *lifecycleScanner, scanLabel string) {
	t.Helper()

	testsupport.RequireEventuallyClosed(t, sc.scanStarted, 5*time.Second, time.Millisecond, "%s never started", scanLabel)
	require.False(t, sc.getScanReturned())
	scanCtx := sc.getScanCtx()
	require.NotNil(t, scanCtx)
	require.NoError(t, scanCtx.Err())

	require.Eventually(t, func() bool {
		return len(recorder.FindNotificationsByMethod("$/snyk.treeView")) > 0
	}, 5*time.Second, 10*time.Millisecond, "pre-shutdown $/snyk.treeView notification never arrived before %s", scanLabel)
	recorder.ClearNotificationsByMethod("$/snyk.treeView")

	shutdownDone := make(chan struct{})
	var shutdownErr error
	go func() {
		defer close(shutdownDone)
		_, shutdownErr = loc.Client.Call(t.Context(), "shutdown", nil)
	}()

	testsupport.RequireEventuallyClosed(t, sc.scanCanceled, 5*time.Second, time.Millisecond, "shutdown did not cancel %s", scanLabel)

	select {
	case <-shutdownDone:
		t.Fatalf("shutdown returned while %s was still exiting", scanLabel)
	case <-time.After(20 * time.Millisecond):
	}
	require.False(t, sc.getScanReturned())

	require.Empty(t, recorder.FindNotificationsByMethod("$/snyk.treeView"), "no $/snyk.treeView notification should arrive before postScanAction runs")
	close(sc.allowPostAction)

	var notifications []jrpc2.Request
	require.Eventually(t, func() bool {
		notifications = recorder.FindNotificationsByMethod("$/snyk.treeView")
		return len(notifications) > 0
	}, 2*time.Second, 10*time.Millisecond, "postScanAction $/snyk.treeView notification was not delivered while %s was unwinding", scanLabel)

	var tv types.TreeView
	require.NoError(t, json.Unmarshal([]byte(notifications[len(notifications)-1].ParamString()), &tv))
	require.NotEmpty(t, tv.TreeViewHtml)

	select {
	case <-shutdownDone:
		t.Fatalf("shutdown returned before %s exited", scanLabel)
	default:
	}
	require.False(t, sc.getScanReturned())

	close(sc.allowScanExit)

	testsupport.RequireEventuallyClosed(t, shutdownDone, 5*time.Second, time.Millisecond, "shutdown did not return after %s exited", scanLabel)

	require.NoError(t, shutdownErr)
	require.True(t, sc.getScanReturned(), "shutdown must await %s before returning", scanLabel)
	require.ErrorIs(t, scanCtx.Err(), context.Canceled)
}

func Test_Shutdown_CancelsAndAwaitsWorkspaceFolderScan(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	conf := engine.GetConfiguration()

	sc := newLifecycleScanner()
	sc.blockInit = false
	defer close(sc.release)

	loc, recorder, deps := setupServer(t, engine, tokenService, WithRealDI(), WithScanner(sc))
	ws := workspace.New(
		conf, engine.GetLogger(), performance.NewInstrumentor(), sc,
		deps.HoverService, deps.ScanNotifier, deps.Notifier, deps.ScanPersister,
		deps.ScanStateAggregator, deps.FeatureFlagService, deps.ConfigResolver, engine,
	)
	config.SetWorkspace(conf, ws)

	_, err := loc.Client.Call(t.Context(), "initialize", buildInitParams(t, 0))
	require.NoError(t, err)
	_, err = loc.Client.Call(t.Context(), "initialized", types.InitializedParams{})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return conf.GetBool(types.SettingIsLspInitialized)
	}, 5*time.Second, 10*time.Millisecond)

	require.Eventually(t, func() bool {
		return len(recorder.FindNotificationsByMethod("$/snyk.treeView")) > 0
	}, 5*time.Second, 10*time.Millisecond)
	recorder.ClearNotificationsByMethod("$/snyk.treeView")

	folderDir := t.TempDir()
	_, err = loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Added: []types.WorkspaceFolder{
				{Name: "added-folder", Uri: uri.PathToUri(types.FilePath(folderDir))},
			},
		},
	})
	require.NoError(t, err)

	assertShutdownCancelsAndAwaitsScan(t, loc, recorder, sc, "workspace folder scan")
}

func Test_Shutdown_CancelsAndAwaitsInitialWorkspaceScan(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	conf := engine.GetConfiguration()

	sc := newLifecycleScanner()
	sc.blockInit = false
	defer close(sc.release)

	loc, recorder, _ := setupServer(t, engine, tokenService, WithRealDI(), WithScanner(sc))

	_, err := loc.Client.Call(t.Context(), "initialize", buildInitParams(t, 1))
	require.NoError(t, err)
	_, err = loc.Client.Call(t.Context(), "initialized", types.InitializedParams{})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return conf.GetBool(types.SettingIsLspInitialized)
	}, 5*time.Second, 10*time.Millisecond)

	assertShutdownCancelsAndAwaitsScan(t, loc, recorder, sc, "initial workspace scan")
}

func Test_BackgroundTasks_AfterWait_DoesNotRunOrPanic(t *testing.T) {
	tasks := &backgroundTasks{}
	require.True(t, tasks.wait(time.Second))

	taskRan := make(chan struct{}, 1)
	watchedRan := false
	require.NotPanics(t, func() {
		tasks.goTask(func() { taskRan <- struct{}{} })
		tasks.startWatched(func() <-chan struct{} {
			watchedRan = true
			ch := make(chan struct{})
			close(ch)
			return ch
		})
	})

	require.False(t, watchedRan)
	require.True(t, tasks.wait(time.Second))
	testsupport.RequireNeverReceive(t, taskRan, 50*time.Millisecond, time.Millisecond, "goTask must not run fn after wait")
}

func Test_BackgroundTasks_WaitReturnsFalseOnTimeout(t *testing.T) {
	t.Run("blocked goTask", func(t *testing.T) {
		tasks := &backgroundTasks{}
		started := make(chan struct{})
		release := make(chan struct{})
		defer func() {
			close(release)
			require.True(t, tasks.wait(time.Second))
		}()

		tasks.goTask(func() {
			close(started)
			<-release
		})
		testsupport.RequireEventuallyClosed(t, started, 5*time.Second, time.Millisecond, "blocked task did not start")

		require.False(t, tasks.wait(20*time.Millisecond))
	})

	t.Run("blocked startWatched", func(t *testing.T) {
		tasks := &backgroundTasks{}
		watchedDone := make(chan struct{})
		defer func() {
			close(watchedDone)
			require.True(t, tasks.wait(time.Second))
		}()

		tasks.startWatched(func() <-chan struct{} { return watchedDone })

		require.False(t, tasks.wait(20*time.Millisecond))
	})
}
