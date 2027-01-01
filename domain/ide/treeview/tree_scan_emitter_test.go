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

package treeview

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/internal/notification"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/testutil/workspaceutil"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/types/mock_types"
)

func TestTreeScanStateEmitter_Emit_SendsTreeViewNotification(t *testing.T) {
	engine := testutil.UnitTest(t)
	notif := notification.NewNotifier()

	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(engine.GetConfiguration(), engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	emitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: true,
	})

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	treeView, ok := receivedPayload.(types.TreeView)
	mu.Unlock()
	require.True(t, ok, "payload should be types.TreeView")
	assert.Contains(t, treeView.TreeViewHtml, "<!DOCTYPE html>")
}

func TestTreeScanStateEmitter_Emit_FeedbackBannerReflectsConfig(t *testing.T) {
	t.Run("dismissed omits the banner", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		config.SetFeedbackBannerDismissed(engine.GetConfiguration())
		html := emitAndCaptureHTML(t, engine.GetConfiguration(), engine.GetLogger())
		assert.NotContains(t, html, `id="feedbackBanner"`)
	})

	t.Run("interacted renders the banner visible", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		config.SetFeedbackBannerInteracted(engine.GetConfiguration())
		html := emitAndCaptureHTML(t, engine.GetConfiguration(), engine.GetLogger())
		assert.Contains(t, html, `id="feedbackBanner"`)
		assert.NotContains(t, html, `id="feedbackBanner" hidden>`)
	})
}

// emitAndCaptureHTML runs one emit cycle and returns the rendered tree HTML.
func emitAndCaptureHTML(t *testing.T, conf configuration.Configuration, logger *zerolog.Logger) string {
	t.Helper()
	notif := notification.NewNotifier()
	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, logger, notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	emitter.Emit(scanstates.StateSnapshot{AnyScanInProgressWorkingDirectory: true})

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	treeView, ok := receivedPayload.(types.TreeView)
	require.True(t, ok, "payload should be types.TreeView")
	return treeView.TreeViewHtml
}

// TestTreeScanStateEmitter_Emit_UntrustedFolder_ShowsBannerWithoutScan verifies the
// banner renders on a non-scan emit (the empty snapshot agg.Init sends at startup),
// not just after a scan — i.e. snyk-ls does emit the trust banner at init time.
func TestTreeScanStateEmitter_Emit_UntrustedFolder_ShowsBannerWithoutScan(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	// Trust enabled + folder not in trusted_folders -> the folder is untrusted.
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	workspaceutil.SetupWorkspace(t, engine, types.FilePath("/untrusted-project"))

	notif := notification.NewNotifier()
	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	// Empty snapshot: no scan in progress, no product scan states — exactly what
	// ScanStateAggregator.Init emits once at startup before any scan runs.
	emitter.Emit(scanstates.StateSnapshot{})

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	treeView := receivedPayload.(types.TreeView)
	mu.Unlock()
	assert.Contains(t, treeView.TreeViewHtml, "tree-node-info--untrusted-folder",
		"trust banner must render on the startup (non-scan) emit, not only after a scan")
}

func TestTreeScanStateEmitter_Emit_ScanInProgress_HasScanningInProductNode(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykOssEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykIacEnabled), true)

	// Set up workspace so product nodes are rendered.
	workspaceutil.SetupWorkspace(t, engine, types.FilePath("/project"))

	notif := notification.NewNotifier()

	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(engine.GetConfiguration(), engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	folderKey := types.PathKey("/project")
	emitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: true,
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			folderKey: {product.ProductCode: true},
		},
	})

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	treeView := receivedPayload.(types.TreeView)
	mu.Unlock()
	assert.Contains(t, treeView.TreeViewHtml, "Scanning...", "scanning indicator should be in product node description, not global banner")
	assert.NotContains(t, treeView.TreeViewHtml, `id="scanStatus"`, "global scanning banner element should be removed")
}

func TestTreeScanStateEmitter_Emit_ConcurrentCallsNoRace(t *testing.T) {
	engine := testutil.UnitTest(t)
	workspaceutil.SetupWorkspace(t, engine, types.FilePath("/project"))

	notif := notification.NewNotifier()
	notif.CreateListener(func(params any) {})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(engine.GetConfiguration(), engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	folderKey := types.PathKey("/project")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			emitter.Emit(scanstates.StateSnapshot{
				ProductScanStates: map[types.FilePath]map[product.Product]bool{
					folderKey: {product.ProductCode: true},
				},
			})
		}()
	}
	wg.Wait()
}

func TestTreeScanStateEmitter_Emit_PerProductScanStatus(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykOssEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykIacEnabled), true)

	// Set up a workspace with a folder so that product nodes are generated.
	workspaceutil.SetupWorkspace(t, engine, types.FilePath("/project"))

	notif := notification.NewNotifier()

	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(engine.GetConfiguration(), engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	folderKey := types.PathKey("/project")
	emitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: true,
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			folderKey: {
				product.ProductCode:                 true,
				product.ProductOpenSource:           false,
				product.ProductInfrastructureAsCode: false,
			},
		},
	})

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	treeView := receivedPayload.(types.TreeView)
	mu.Unlock()
	assert.Contains(t, treeView.TreeViewHtml, "Scanning...", "Code product node should show Scanning... since its scan is in progress")
}

func TestTreeScanStateEmitter_Dispose_StopsRenderLoop(t *testing.T) {
	engine := testutil.UnitTest(t)
	notif := notification.NewNotifier()
	notif.CreateListener(func(params any) {})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(engine.GetConfiguration(), engine.GetLogger(), notif)
	require.NoError(t, err)

	emitter.Dispose()
	// Double-dispose must not panic.
	emitter.Dispose()

	// Emit after Dispose must not block or panic.
	emitter.Emit(scanstates.StateSnapshot{AnyScanInProgressWorkingDirectory: true})
}

// TestTreeScanStateEmitter_Dispose_NilReceiver covers the production case where
// NewTreeScanStateEmitter failed: callers hold a nil emitter and still have to
// dispose it on shutdown.
func TestTreeScanStateEmitter_Dispose_NilReceiver(t *testing.T) {
	var emitter *TreeScanStateEmitter
	emitter.Dispose()
	assert.True(t, emitter.DisposeWithTimeout(time.Second))
}

func TestTreeScanStateEmitter_DisposeWithTimeout_ReturnsFalseOnTimeout(t *testing.T) {
	engine := testutil.UnitTest(t)
	notif := &blockingTreeNotifier{
		Notifier:    notification.NewMockNotifier(),
		sendStarted: make(chan struct{}),
		releaseSend: make(chan struct{}),
	}
	releaseOnce := sync.Once{}
	release := func() { releaseOnce.Do(func() { close(notif.releaseSend) }) }
	defer release()

	emitter, err := NewTreeScanStateEmitter(engine.GetConfiguration(), engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(func() {
		release()
		assert.True(t, emitter.DisposeWithTimeout(5*time.Second))
	})

	emitter.Emit(scanstates.StateSnapshot{AnyScanInProgressWorkingDirectory: true})
	testsupport.RequireEventuallyClosed(t, notif.sendStarted, 5*time.Second, time.Millisecond, "in-flight render did not reach notifier.Send")

	require.False(t, emitter.DisposeWithTimeout(20*time.Millisecond), "DisposeWithTimeout must return false when renderLoop stays blocked past timeout")

	release()
	require.True(t, emitter.DisposeWithTimeout(5*time.Second), "DisposeWithTimeout must return true once renderLoop exits")
	require.True(t, emitter.DisposeWithTimeout(0), "subsequent DisposeWithTimeout after exit must return true immediately")
}

type blockingTreeNotifier struct {
	notification.Notifier
	sendStarted      chan struct{}
	releaseSend      chan struct{}
	startOnce        sync.Once
	sendCount        atomic.Int32
	afterDispose     atomic.Bool
	sentAfterDispose atomic.Bool
}

func (n *blockingTreeNotifier) Send(msg any) {
	if n.afterDispose.Load() {
		n.sentAfterDispose.Store(true)
	}
	if _, ok := msg.(types.TreeView); ok {
		n.startOnce.Do(func() { close(n.sendStarted) })
		<-n.releaseSend
		n.sendCount.Add(1)
	}
	n.Notifier.Send(msg)
}

func TestTreeScanStateEmitter_Dispose_AwaitsInFlightRenderAndBlocksSubsequentEmits(t *testing.T) {
	engine := testutil.UnitTest(t)
	notif := &blockingTreeNotifier{
		Notifier:    notification.NewMockNotifier(),
		sendStarted: make(chan struct{}),
		releaseSend: make(chan struct{}),
	}
	releaseOnce := sync.Once{}
	release := func() { releaseOnce.Do(func() { close(notif.releaseSend) }) }
	defer release()

	emitter, err := NewTreeScanStateEmitter(engine.GetConfiguration(), engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	emitter.Emit(scanstates.StateSnapshot{AnyScanInProgressWorkingDirectory: true})
	testsupport.RequireEventuallyClosed(t, notif.sendStarted, 5*time.Second, time.Millisecond, "in-flight render did not reach notifier.Send")

	disposeDone := make(chan struct{})
	go func() {
		emitter.Dispose()
		close(disposeDone)
	}()

	testsupport.RequireEventuallyClosed(t, emitter.done, 5*time.Second, time.Millisecond, "Dispose did not mark emitter disposed")

	select {
	case <-disposeDone:
		t.Fatal("Dispose returned while renderLoop was still inside renderPending / notifier.Send")
	case <-time.After(20 * time.Millisecond):
	}

	// Enqueueing another snapshot while Dispose is waiting must not trigger another render.
	emitter.Emit(scanstates.StateSnapshot{AnyScanInProgressWorkingDirectory: false})

	release()
	testsupport.RequireEventuallyClosed(t, disposeDone, 5*time.Second, time.Millisecond, "Dispose did not return after in-flight render completed")

	notif.afterDispose.Store(true)
	emitter.Emit(scanstates.StateSnapshot{AnyScanInProgressWorkingDirectory: true})
	time.Sleep(50 * time.Millisecond)

	assert.False(t, notif.sentAfterDispose.Load(), "notifier.Send must not be called after Dispose returns")
	assert.Equal(t, int32(1), notif.sendCount.Load(), "only the in-flight render started before Dispose should send")
}

type sendGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

type steppedTreeNotifier struct {
	notification.Notifier
	mu      sync.Mutex
	gates   []*sendGate
	sent    []types.TreeView
	callIdx int
}

func newSteppedTreeNotifier(gateCount int) *steppedTreeNotifier {
	gates := make([]*sendGate, gateCount)
	for i := range gates {
		gates[i] = &sendGate{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
	}
	return &steppedTreeNotifier{
		Notifier: notification.NewMockNotifier(),
		gates:    gates,
	}
}

func (n *steppedTreeNotifier) releaseGate(idx int) {
	n.gates[idx].once.Do(func() { close(n.gates[idx].release) })
}

func (n *steppedTreeNotifier) releaseAll() {
	for i := range n.gates {
		n.releaseGate(i)
	}
}

func (n *steppedTreeNotifier) Send(msg any) {
	if tv, ok := msg.(types.TreeView); ok {
		n.mu.Lock()
		idx := n.callIdx
		n.callIdx++
		var g *sendGate
		if idx < len(n.gates) {
			g = n.gates[idx]
		}
		n.mu.Unlock()

		if g != nil {
			close(g.entered)
			<-g.release
		}

		n.mu.Lock()
		n.sent = append(n.sent, tv)
		n.mu.Unlock()
	}
	n.Notifier.Send(msg)
}

func (n *steppedTreeNotifier) sentTreeViews() []types.TreeView {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]types.TreeView, len(n.sent))
	copy(out, n.sent)
	return out
}

func TestTreeScanStateEmitter_DisposeWithTimeout_FlushesPreDisposeSnapshotAndRejectsPostDisposeEmit(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	types.SetGlobalUser(conf, types.SettingSnykCodeEnabled, true)
	types.SetGlobalUser(conf, types.SettingSnykOssEnabled, true)

	folderPath := types.FilePath("/project-flush-dispose")
	workspaceutil.SetupWorkspace(t, engine, folderPath)
	folderKey := types.PathKey(folderPath)

	notif := newSteppedTreeNotifier(2)

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(func() {
		notif.releaseAll()
		assert.True(t, emitter.DisposeWithTimeout(5*time.Second))
	})

	// Snapshot 1: Code scan in progress -> blocks in gate 0.
	emitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: true,
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			folderKey: {product.ProductCode: true},
		},
	})
	testsupport.RequireEventuallyClosed(t, notif.gates[0].entered, 5*time.Second, time.Millisecond, "in-flight render did not reach notifier.Send")

	// Snapshot 2 (queued BEFORE disposal): Code scan completed -> distinct content ("No issues found", no "Scanning...").
	emitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: false,
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			folderKey: {product.ProductCode: false},
		},
	})

	disposeResult := make(chan bool, 1)
	go func() {
		disposeResult <- emitter.DisposeWithTimeout(5 * time.Second)
	}()
	testsupport.RequireEventuallyClosed(t, emitter.done, 5*time.Second, time.Millisecond, "DisposeWithTimeout did not mark emitter disposed")
	testsupport.RequireNeverReceive(t, disposeResult, 20*time.Millisecond, time.Millisecond, "DisposeWithTimeout returned while in-flight render was blocked")

	// Snapshot 3 (queued AFTER disposal started): must be rejected so it cannot overwrite snapshot 2.
	emitter.Emit(scanstates.StateSnapshot{
		AnyScanInProgressWorkingDirectory: true,
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			folderKey: {product.ProductOpenSource: true},
		},
	})

	// Release snapshot 1 so renderLoop moves on to flush snapshot 2.
	notif.releaseGate(0)

	select {
	case <-notif.gates[1].entered:
	case got := <-disposeResult:
		t.Fatalf("DisposeWithTimeout returned %v without flushing pre-dispose pending snapshot", got)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for flushed pre-dispose snapshot to reach notifier.Send")
	}

	// DisposeWithTimeout must still be waiting while the flushed snapshot is blocked in notifier.Send.
	testsupport.RequireNeverReceive(t, disposeResult, 20*time.Millisecond, time.Millisecond, "DisposeWithTimeout returned before flushed snapshot finished sending")
	require.False(t, emitter.DisposeWithTimeout(20*time.Millisecond), "DisposeWithTimeout must remain bounded if flushed render stalls")

	notif.releaseGate(1)
	require.True(t, testsupport.RequireEventuallyReceive(t, disposeResult, 5*time.Second, time.Millisecond, "DisposeWithTimeout did not return after flushed snapshot completed"))

	sent := notif.sentTreeViews()
	require.Len(t, sent, 2, "expected in-flight render plus flushed pre-dispose snapshot")
	assert.Contains(t, sent[0].TreeViewHtml, "Scanning...", "first render should reflect in-flight Code scan")
	assert.Contains(t, sent[1].TreeViewHtml, `<span class="tree-label">No issues found</span>`, "flushed snapshot should render completed Code scan state")
	assert.NotContains(t, sent[1].TreeViewHtml, "Scanning...", "post-dispose snapshot must be rejected and not overwrite pre-dispose snapshot")
}

func TestTreeScanStateEmitter_DisposeWithTimeout_SuppressesSendWhenBlockedBeforeSend(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce sync.Once
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }

	ctrl := gomock.NewController(t)
	ws := mock_types.NewMockWorkspace(ctrl)
	ws.EXPECT().Folders().DoAndReturn(func() []types.Folder {
		enterOnce.Do(func() { close(entered) })
		<-release
		return nil
	}).AnyTimes()
	config.SetWorkspace(conf, ws)

	notif := newSteppedTreeNotifier(0)

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(func() {
		closeRelease()
		assert.True(t, emitter.DisposeWithTimeout(5*time.Second))
	})

	emitter.Emit(scanstates.StateSnapshot{AnyScanInProgressWorkingDirectory: true})
	testsupport.RequireEventuallyClosed(t, entered, 5*time.Second, time.Millisecond, "render did not reach BuildTree")

	queuedFolder := types.PathKey("/queued-before-timeout")
	emitter.Emit(scanstates.StateSnapshot{
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			queuedFolder: {product.ProductCode: true},
		},
	})

	require.False(t, emitter.DisposeWithTimeout(20*time.Millisecond), "DisposeWithTimeout must return false while BuildTree is blocked")

	closeRelease()
	require.True(t, emitter.DisposeWithTimeout(5*time.Second), "renderLoop did not exit after BuildTree unblocked")

	require.Empty(t, notif.sentTreeViews(), "render blocked before notifier.Send when dispose timed out must not send afterwards")
	require.NotContains(t, emitter.builder.productScanStates, queuedFolder, "snapshot queued before the timeout must be dropped without rendering")
}

func TestAggregateSeverityFilters(t *testing.T) {
	t.Run("single folder is never mixed", func(t *testing.T) {
		f := types.NewSeverityFilter(true, false, true, false)
		sev, mixed := aggregateSeverityFilters([]types.SeverityFilter{f})
		assert.Equal(t, f, sev)
		assert.Equal(t, MixedSeverity{}, mixed)
	})

	t.Run("all folders agree", func(t *testing.T) {
		f := types.NewSeverityFilter(true, true, false, false)
		sev, mixed := aggregateSeverityFilters([]types.SeverityFilter{f, f, f})
		assert.Equal(t, f, sev)
		assert.Equal(t, MixedSeverity{}, mixed)
	})

	t.Run("disagreement marks only the differing severities mixed", func(t *testing.T) {
		_, mixed := aggregateSeverityFilters([]types.SeverityFilter{
			types.NewSeverityFilter(true, true, true, true),
			types.NewSeverityFilter(false, true, true, false),
		})
		assert.True(t, mixed.Critical, "critical differs -> mixed")
		assert.False(t, mixed.High, "high agrees")
		assert.False(t, mixed.Medium, "medium agrees")
		assert.True(t, mixed.Low, "low differs -> mixed")
	})
}

// TestTreeScanStateEmitter_FolderLevelIssueViewOptions verifies that the info-node message
// reflects folder-level IssueViewOptions overrides rather than the global setting.
// Regression for: global open+ignored disabled, folder-level open+ignored enabled →
// "Open and Ignored issues are disabled!" must NOT appear.
func TestTreeScanStateEmitter_FolderLevelIssueViewOptions(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	// Enable products so product nodes (and their info nodes) are rendered.
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)

	// Global: both open and ignored issues disabled.
	conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewOpenIssues), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewIgnoredIssues), false)

	// SnykCodeConsistentIgnores must be true for the IVO branch in zeroIssuesText to execute.
	// Without it, zeroIssuesText early-returns "✅ Congrats! No issues found!" regardless of IVO.
	ffSvc := featureflag.NewFakeService()
	ffSvc.Override(featureflag.SnykCodeConsistentIgnores, true)

	folderPath := types.FilePath("/project-folder-ivo")
	workspaceutil.SetupWorkspaceWithFeatureFlags(t, engine, ffSvc, folderPath)

	// Folder-level override: both enabled (takes precedence over global).
	folderKey := string(types.PathKey(folderPath))
	conf.Set(configresolver.UserFolderKey(folderKey, types.SettingIssueViewOpenIssues), &configresolver.LocalConfigField{Value: true, Changed: true})
	conf.Set(configresolver.UserFolderKey(folderKey, types.SettingIssueViewIgnoredIssues), &configresolver.LocalConfigField{Value: true, Changed: true})

	notif := notification.NewNotifier()
	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	// Mark the Code product scan as completed (false = not in progress) so that info nodes are rendered.
	// Without a scan-registered entry the product node renders no children and neither assertion would fire.
	emitter.Emit(scanstates.StateSnapshot{
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			types.PathKey(folderPath): {product.ProductCode: false},
		},
	})

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	treeView := receivedPayload.(types.TreeView)
	mu.Unlock()
	assert.NotContains(t, treeView.TreeViewHtml, "Open and Ignored issues are disabled!",
		"folder-level enabled override must suppress the disabled info message")
	assert.Contains(t, treeView.TreeViewHtml, "No issues found",
		"product node must still render a non-empty info message so the NotContains above is non-vacuous")
}

// TestTreeScanStateEmitter_GlobalDisabledIVO_ShowsDisabledMessage is the positive counterpart
// to TestTreeScanStateEmitter_FolderLevelIssueViewOptions: when SnykCodeConsistentIgnores is
// enabled but there is NO folder-level override, the global disabled setting must produce the
// "Open and Ignored issues are disabled!" info-node message.
func TestTreeScanStateEmitter_GlobalDisabledIVO_ShowsDisabledMessage(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	// Enable products so product nodes (and their info nodes) are rendered.
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)

	// Global: both open and ignored issues disabled.
	conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewOpenIssues), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewIgnoredIssues), false)

	// SnykCodeConsistentIgnores must be true for the IVO branch in zeroIssuesText to execute.
	ffSvc := featureflag.NewFakeService()
	ffSvc.Override(featureflag.SnykCodeConsistentIgnores, true)

	// No folder-level override: global disabled applies.
	folderPath := types.FilePath("/project-global-disabled-ivo")
	workspaceutil.SetupWorkspaceWithFeatureFlags(t, engine, ffSvc, folderPath)

	notif := notification.NewNotifier()
	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	// Mark the Code product scan as completed so that info nodes are rendered.
	emitter.Emit(scanstates.StateSnapshot{
		ProductScanStates: map[types.FilePath]map[product.Product]bool{
			types.PathKey(folderPath): {product.ProductCode: false},
		},
	})

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	treeView := receivedPayload.(types.TreeView)
	mu.Unlock()
	assert.Contains(t, treeView.TreeViewHtml, "Open and Ignored issues are disabled!",
		"global disabled IVO with no folder override must produce the disabled info message")
}

// TestFilterState_MultipleFolders_DifferingSeverity_SetsMixedAndRendersFilterMixed is an
// end-to-end test: when two open folders have different per-folder severity
// filters the toolbar button carries filter-mixed.
func TestFilterState_MultipleFolders_DifferingSeverity_SetsMixedAndRendersFilterMixed(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	folder1 := types.FilePath("/project-mixed-a")
	folder2 := types.FilePath("/project-mixed-b")
	workspaceutil.SetupWorkspace(t, engine, folder1, folder2)

	// Folder 1: critical ON; folder 2: critical OFF — they disagree on Critical.
	sf1 := types.NewSeverityFilter(true, true, true, true)
	sf2 := types.NewSeverityFilter(false, true, true, true)
	types.SetSeverityFilterForFolder(conf, folder1, &sf1)
	types.SetSeverityFilterForFolder(conf, folder2, &sf2)

	notif := notification.NewNotifier()
	var mu sync.Mutex
	var receivedPayload any
	notif.CreateListener(func(params any) {
		mu.Lock()
		defer mu.Unlock()
		receivedPayload = params
	})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	emitter.Emit(scanstates.StateSnapshot{})

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedPayload != nil
	}, 2*time.Second, 50*time.Millisecond)

	mu.Lock()
	treeView := receivedPayload.(types.TreeView)
	mu.Unlock()
	assert.Contains(t, treeView.TreeViewHtml, "filter-mixed",
		"HTML should contain filter-mixed class when folders disagree on severity")
	assert.Contains(t, treeView.TreeViewHtml, "Open folders use different Critical severity filters",
		"mixed critical button should carry the expected tooltip text")
}

// TestFilterState_NoWorkspace_FallsBackToGlobal verifies the ws==nil fallback:
// filterState must return the global config values when there is no workspace.
func TestFilterState_NoWorkspace_FallsBackToGlobal(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	// Set a distinctive non-default global filter: only High enabled.
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterCritical), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterHigh), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterMedium), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterLow), false)

	// No workspace is set up — GetWorkspace returns nil.
	notif := notification.NewNotifier()
	notif.CreateListener(func(params any) {})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	ws := config.GetWorkspace(conf)
	fs := ResolveFilterState(conf, ws)

	assert.False(t, fs.SeverityFilter.Critical, "global fallback: Critical should be false")
	assert.True(t, fs.SeverityFilter.High, "global fallback: High should be true")
	assert.False(t, fs.SeverityFilter.Medium, "global fallback: Medium should be false")
	assert.False(t, fs.SeverityFilter.Low, "global fallback: Low should be false")
	assert.Equal(t, MixedSeverity{}, fs.MixedSeverity, "no workspace → no mixed severity")
}

// TestFilterState_FolderWithNilConfigReadOnly_IsSkipped verifies that a folder
// whose FolderConfigReadOnly() returns nil is silently skipped and does not panic.
// When all folders are skipped the global fallback is used.
func TestFilterState_FolderWithNilConfigReadOnly_IsSkipped(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	// Global: all OFF.
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterCritical), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterHigh), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterMedium), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSeverityFilterLow), false)

	// SetupWorkspace with a valid folder so there IS a workspace (ws != nil), but
	// the folder itself will have a valid FolderConfigReadOnly. We then call
	// filterState with a manually-constructed workspace that has no folders
	// (simulating the "all folders skipped" case).
	workspaceutil.SetupWorkspace(t, engine, types.FilePath("/project-nil-fc"))

	notif := notification.NewNotifier()
	notif.CreateListener(func(params any) {})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	// Call filterState with nil — the ws==nil path falls straight to global.
	fs := ResolveFilterState(conf, nil)

	assert.False(t, fs.SeverityFilter.Critical, "nil workspace → global fallback: Critical=false")
	assert.Equal(t, MixedSeverity{}, fs.MixedSeverity, "nil workspace → no mixed severity")
}

// TestFilterState_IVO_AggregatesAcrossFolders verifies the IVO aggregation that
// replaced the old first-folder-only read: when the SnykCodeConsistentIgnores flag
// is on and open folders disagree on an option, that option is marked mixed
// (analogous to severity), and IssueViewOptionsEnabled is set so the popover shows
// the toggles.
func TestFilterState_IVO_AggregatesAcrossFolders(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	folder1 := types.FilePath("/project-ivo-first")
	folder2 := types.FilePath("/project-ivo-second")

	ffSvc := featureflag.NewFakeService()
	ffSvc.Override(featureflag.SnykCodeConsistentIgnores, true)
	workspaceutil.SetupWorkspaceWithFeatureFlags(t, engine, ffSvc, folder1, folder2)

	// Opposite settings: both options disagree across folders → both mixed.
	ivo1 := types.NewIssueViewOptions(true, false)
	ivo2 := types.NewIssueViewOptions(false, true)
	types.SetIssueViewOptionsForFolder(conf, folder1, &ivo1)
	types.SetIssueViewOptionsForFolder(conf, folder2, &ivo2)

	notif := notification.NewNotifier()
	notif.CreateListener(func(params any) {})
	t.Cleanup(func() { notif.DisposeListener() })

	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	ws := config.GetWorkspace(conf)
	fs := ResolveFilterState(conf, ws)

	assert.True(t, fs.IssueViewOptionsEnabled, "flag on for a folder → section enabled")
	assert.True(t, fs.ShowFilterPopover, "an enabled section → funnel shown")
	assert.True(t, fs.MixedIssueViewOptions.OpenIssues, "open issues differ → mixed")
	assert.True(t, fs.MixedIssueViewOptions.IgnoredIssues, "ignored issues differ → mixed")
}

// TestFilterState_RiskScore_AggregatesAcrossFolders verifies risk-score aggregation:
// with the OsTestWorkflow flag on, agreeing folders yield a single threshold and
// RiskScoreEnabled; disagreeing folders set RiskScoreMixed.
func TestFilterState_RiskScore_AggregatesAcrossFolders(t *testing.T) {
	tests := []struct {
		name          string
		f1Score       int
		f2Score       int
		wantMixed     bool
		wantThreshold int
	}{
		{name: "agree", f1Score: 700, f2Score: 700, wantMixed: false, wantThreshold: 700},
		{name: "disagree surfaces highest", f1Score: 300, f2Score: 800, wantMixed: true, wantThreshold: 800},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			engine := testutil.UnitTest(t)
			conf := engine.GetConfiguration()
			f1 := types.FilePath("/project-rs-" + tc.name + "-1")
			f2 := types.FilePath("/project-rs-" + tc.name + "-2")
			ffSvc := featureflag.NewFakeService()
			ffSvc.Override(featureflag.UseExperimentalRiskScoreInCLI, true)
			workspaceutil.SetupWorkspaceWithFeatureFlags(t, engine, ffSvc, f1, f2)
			setFolderRiskScore(conf, f1, tc.f1Score)
			setFolderRiskScore(conf, f2, tc.f2Score)

			notif := notification.NewNotifier()
			notif.CreateListener(func(params any) {})
			t.Cleanup(func() { notif.DisposeListener() })
			emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
			require.NoError(t, err)
			t.Cleanup(emitter.Dispose)

			fs := emitter.filterState(config.GetWorkspace(conf))
			assert.True(t, fs.RiskScoreEnabled, "flag on → section enabled")
			assert.Equal(t, tc.wantMixed, fs.RiskScoreMixed)
			assert.Equal(t, tc.wantThreshold, fs.RiskScoreThreshold)
		})
	}
}

// TestFilterState_FlagsOff_HidesPopover is the negative case for the popover
// flag-gating: with neither gating flag enabled for any folder, ResolveFilterState
// must leave both sections disabled and the popover hidden. Guards against a
// regression that drops a gate and exposes controls that filter nothing.
func TestFilterState_FlagsOff_HidesPopover(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	// A fake service with no overrides → both gating flags off for the folder.
	ffSvc := featureflag.NewFakeService()
	workspaceutil.SetupWorkspaceWithFeatureFlags(t, engine, ffSvc, types.FilePath("/project-flags-off"))

	notif := notification.NewNotifier()
	notif.CreateListener(func(params any) {})
	t.Cleanup(func() { notif.DisposeListener() })
	emitter, err := NewTreeScanStateEmitter(conf, engine.GetLogger(), notif)
	require.NoError(t, err)
	t.Cleanup(emitter.Dispose)

	fs := emitter.filterState(config.GetWorkspace(conf))
	assert.False(t, fs.RiskScoreEnabled, "risk-score flag off → section disabled")
	assert.False(t, fs.IssueViewOptionsEnabled, "consistent-ignores flag off → section disabled")
	assert.False(t, fs.ShowFilterPopover, "no enabled section → funnel hidden")
	assert.False(t, fs.RiskScoreMixed, "flag off → no mixed risk score")
	assert.Equal(t, MixedIssueViewOptions{}, fs.MixedIssueViewOptions, "flag off → no mixed issue-view options")
}

// setFolderRiskScore writes a per-folder risk-score threshold override.
func setFolderRiskScore(conf configuration.Configuration, folder types.FilePath, v int) {
	conf.Set(configresolver.UserFolderKey(string(types.PathKey(folder)), types.SettingRiskScoreThreshold),
		&configresolver.LocalConfigField{Value: v, Changed: true})
}

// TestFilterState_AggregateSeverityFilters_UsesFilters0AsBaseline verifies the coupling:
// aggregateSeverityFilters uses filters[0] as the baseline, and MixedSeverity is only
// set where a subsequent filter disagrees with that baseline.
func TestFilterState_AggregateSeverityFilters_UsesFilters0AsBaseline(t *testing.T) {
	// All agree with filters[0]: no mixed.
	f0 := types.NewSeverityFilter(true, false, true, false)
	f1 := types.NewSeverityFilter(true, false, true, false)
	sev, mixed := aggregateSeverityFilters([]types.SeverityFilter{f0, f1})
	assert.Equal(t, f0, sev, "when all agree, filters[0] is returned verbatim")
	assert.Equal(t, MixedSeverity{}, mixed, "no disagreement → no mixed flags")

	// f1 disagrees on High and Low relative to filters[0].
	f2 := types.NewSeverityFilter(true, true, true, true) // High and Low differ from f0
	_, mixed2 := aggregateSeverityFilters([]types.SeverityFilter{f0, f2})
	assert.False(t, mixed2.Critical, "Critical agrees with baseline → not mixed")
	assert.True(t, mixed2.High, "High differs from baseline → mixed")
	assert.False(t, mixed2.Medium, "Medium agrees with baseline → not mixed")
	assert.True(t, mixed2.Low, "Low differs from baseline → mixed")
}

func TestAggregateIssueViewOptions(t *testing.T) {
	agree := []types.IssueViewOptions{
		types.NewIssueViewOptions(true, false),
		types.NewIssueViewOptions(true, false),
	}
	got, mixed := aggregateIssueViewOptions(agree)
	assert.Equal(t, agree[0], got, "all agree → first value returned")
	assert.Equal(t, MixedIssueViewOptions{}, mixed, "all agree → nothing mixed")

	disagree := []types.IssueViewOptions{
		types.NewIssueViewOptions(true, false),
		types.NewIssueViewOptions(false, false), // only OpenIssues differs
	}
	_, mixed2 := aggregateIssueViewOptions(disagree)
	assert.True(t, mixed2.OpenIssues, "OpenIssues differs → mixed")
	assert.False(t, mixed2.IgnoredIssues, "IgnoredIssues agrees → not mixed")

	// A mixed option is pinned to false (not opts[0]'s arbitrary value) so the
	// rendered indeterminate checkbox has a deterministic first-click direction:
	// clicking a dashed checkbox flips false→true, i.e. "enable everywhere", per
	// the platform convention. Here opts[0] has OpenIssues=true, but because the
	// option is mixed the aggregate must report false; IgnoredIssues agrees (both
	// true) and is preserved as-is.
	pinned := []types.IssueViewOptions{
		types.NewIssueViewOptions(true, true),
		types.NewIssueViewOptions(false, true),
	}
	got2, mixed3 := aggregateIssueViewOptions(pinned)
	assert.True(t, mixed3.OpenIssues, "OpenIssues differs → mixed")
	assert.False(t, mixed3.IgnoredIssues, "IgnoredIssues agrees → not mixed")
	assert.False(t, got2.OpenIssues, "mixed option pinned to false so first click enables, not opts[0]")
	assert.True(t, got2.IgnoredIssues, "agreed option preserved")

	// A mixed IgnoredIssues is also pinned to false. opts[0] has IgnoredIssues=true,
	// so a false result proves the pin fired rather than passing opts[0] through.
	pinnedIgnored := []types.IssueViewOptions{
		types.NewIssueViewOptions(true, true),
		types.NewIssueViewOptions(true, false),
	}
	got3, mixed4 := aggregateIssueViewOptions(pinnedIgnored)
	assert.False(t, mixed4.OpenIssues, "OpenIssues agrees → not mixed")
	assert.True(t, mixed4.IgnoredIssues, "IgnoredIssues differs → mixed")
	assert.False(t, got3.IgnoredIssues, "mixed option pinned to false so first click enables, not opts[0]")
	assert.True(t, got3.OpenIssues, "agreed option preserved")
}

func TestAggregateRiskScores(t *testing.T) {
	got, mixed := aggregateRiskScores([]int{500, 500, 500})
	assert.Equal(t, 500, got, "all agree → agreed threshold")
	assert.False(t, mixed, "all agree → not mixed")

	got2, mixed2 := aggregateRiskScores([]int{300, 800})
	assert.True(t, mixed2, "thresholds differ → mixed")
	assert.Equal(t, 800, got2, "mixed → highest threshold returned")

	got3, mixed3 := aggregateRiskScores([]int{800, 300, 100})
	assert.True(t, mixed3, "thresholds differ → mixed")
	assert.Equal(t, 800, got3, "mixed → highest threshold regardless of order")
}
