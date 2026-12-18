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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/domain/ide/treeview"
	"github.com/snyk/snyk-ls/domain/scanstates"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/notification"
	er "github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
)

// Shutdown must cancel the writers before it stops the reader: scanners send to
// the progress channel with an unguarded write, so stopping the listener while
// scans are still in flight leaves only the channel buffer between a scan and a
// permanent block.
func Test_Shutdown_CancelsScansBeforeStoppingProgressListener(t *testing.T) {
	engine := testutil.UnitTest(t)
	logger := engine.GetLogger()

	ctx := ctx2.NewContextWithLogger(t.Context(), logger)
	ctx = ctx2.NewContextWithDependencies(ctx, map[string]any{
		ctx2.DepNotifier:      notification.NewNotifier(),
		ctx2.DepErrorReporter: er.NewTestErrorReporter(engine),
	})

	progressStopChan := make(chan bool, 1)
	listenerStoppedFirst := false
	scanCanceled := false
	scanCancel := func() {
		scanCanceled = true
		listenerStoppedFirst = len(progressStopChan) > 0
	}

	require.NoError(t, shutdown(ctx, engine.GetConfiguration(), progressStopChan, scanCancel, nil, &backgroundInit{}, &backgroundTasks{}))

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
	logger := engine.GetLogger()
	conf := engine.GetConfiguration()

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

	treeEmitter.Emit(scanstates.StateSnapshot{})
	testsupport.RequireEventuallyReceive(t, treeSent, 2*time.Second, time.Millisecond, "treeEmitter did not emit before shutdown")

	drainTreeSent := func() {
		for {
			select {
			case <-treeSent:
			default:
				return
			}
		}
	}

	disposeListenerCalled := false
	shutdownNotif := &disposeHookNotifier{
		Notifier: notification.NewNotifier(),
		onDispose: func() {
			disposeListenerCalled = true
			require.Eventually(t, func() bool {
				drainTreeSent()
				treeEmitter.Emit(scanstates.StateSnapshot{})
				select {
				case <-treeSent:
					return false
				case <-time.After(300 * time.Millisecond):
					return true
				}
			}, 2*time.Second, 10*time.Millisecond,
				"treeEmitter must already be disposed before notifier.DisposeListener()")
		},
	}

	ctx := ctx2.NewContextWithLogger(t.Context(), logger)
	ctx = ctx2.NewContextWithDependencies(ctx, map[string]any{
		ctx2.DepNotifier:      shutdownNotif,
		ctx2.DepErrorReporter: er.NewTestErrorReporter(engine),
	})

	require.NoError(t, shutdown(ctx, conf, make(chan bool, 1), func() {}, treeEmitter, &backgroundInit{}, &backgroundTasks{}))
	require.True(t, disposeListenerCalled)
}
