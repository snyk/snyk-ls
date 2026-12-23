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

package command

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/domain/ide/workspace"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/domain/snyk/persistence"
	"github.com/snyk/snyk-ls/domain/snyk/scanner"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/internal/notification"
	"github.com/snyk/snyk-ls/internal/observability/performance"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
)

func TestUpdateFolderConfig_SetBaseBranch_UpdatesConfig(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath("/test/project")
	cmd := &updateFolderConfig{
		command: types.CommandData{
			Arguments: []any{
				string(folderPath),
				map[string]any{"baseBranch": "develop"},
			},
		},
		engine: engine,
	}

	result, err := cmd.Execute(context.Background())
	require.NoError(t, err)
	assert.Equal(t, true, result)

	fc := config.GetFolderConfigFromEngine(engine, testutil.DefaultConfigResolver(engine), folderPath, engine.GetLogger())
	require.NotNil(t, fc)
	assert.Equal(t, "develop", fc.BaseBranch())
}

func TestUpdateFolderConfig_MissingArgs_ReturnsError(t *testing.T) {
	engine := testutil.UnitTest(t)

	cmd := &updateFolderConfig{
		command: types.CommandData{
			Arguments: []any{},
		},
		engine: engine,
	}

	_, err := cmd.Execute(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expected 2 arguments")
}

func TestUpdateFolderConfig_EmptyFolderPath_ReturnsError(t *testing.T) {
	engine := testutil.UnitTest(t)

	cmd := &updateFolderConfig{
		command: types.CommandData{
			Arguments: []any{
				"",
				map[string]any{"baseBranch": "develop"},
			},
		},
		engine: engine,
	}

	_, err := cmd.Execute(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "empty folder path")
}

func TestUpdateFolderConfig_SetBaseBranch_ClearsReferenceFolderPath(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())
	refDir := types.FilePath(t.TempDir())

	engineConfig := engine.GetConfiguration()
	fp := string(types.PathKey(folderPath))
	engineConfig.Set(configresolver.UserFolderKey(fp, types.SettingReferenceFolder), &configresolver.LocalConfigField{Value: string(refDir), Changed: true})

	cmd := &updateFolderConfig{
		command: types.CommandData{
			Arguments: []any{
				string(folderPath),
				map[string]any{"baseBranch": "develop"},
			},
		},
		engine: engine,
	}

	_, err := cmd.Execute(context.Background())
	require.NoError(t, err)

	fc := config.GetFolderConfigFromEngine(engine, testutil.DefaultConfigResolver(engine), folderPath, engine.GetLogger())
	assert.Equal(t, "develop", fc.BaseBranch())
	assert.Empty(t, fc.ReferenceFolderPath(), "setting baseBranch should clear referenceFolderPath")
}

func TestUpdateFolderConfig_SetReferenceFolderPath_ClearsBaseBranch(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())
	refDir := t.TempDir()

	engineConfig := engine.GetConfiguration()
	fp := string(types.PathKey(folderPath))
	engineConfig.Set(configresolver.UserFolderKey(fp, types.SettingBaseBranch), &configresolver.LocalConfigField{Value: "main", Changed: true})
	engineConfig.Set(configresolver.UserFolderKey(fp, types.SettingReferenceBranch), &configresolver.LocalConfigField{Value: "main", Changed: true})

	cmd := &updateFolderConfig{
		command: types.CommandData{
			Arguments: []any{
				string(folderPath),
				map[string]any{"referenceFolderPath": refDir},
			},
		},
		engine: engine,
	}

	_, err := cmd.Execute(context.Background())
	require.NoError(t, err)

	fc := config.GetFolderConfigFromEngine(engine, testutil.DefaultConfigResolver(engine), folderPath, engine.GetLogger())
	assert.Equal(t, types.FilePath(refDir), fc.ReferenceFolderPath())
	assert.Empty(t, fc.BaseBranch(), "setting referenceFolderPath should clear baseBranch")
}

func TestUpdateFolderConfig_ClearReferenceFolderPath(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())
	refDir := types.FilePath(t.TempDir())

	engineConfig := engine.GetConfiguration()
	fp := string(types.PathKey(folderPath))
	engineConfig.Set(configresolver.UserFolderKey(fp, types.SettingReferenceFolder), &configresolver.LocalConfigField{Value: string(refDir), Changed: true})

	cmd := &updateFolderConfig{
		command: types.CommandData{
			Arguments: []any{
				string(folderPath),
				map[string]any{"referenceFolderPath": ""},
			},
		},
		engine: engine,
	}

	_, err := cmd.Execute(context.Background())
	require.NoError(t, err)

	fc := config.GetFolderConfigFromEngine(engine, testutil.DefaultConfigResolver(engine), folderPath, engine.GetLogger())
	assert.Empty(t, fc.ReferenceFolderPath(), "empty referenceFolderPath should clear it")
}

func TestUpdateFolderConfig_InvalidConfigUpdate_ReturnsError(t *testing.T) {
	engine := testutil.UnitTest(t)

	cmd := &updateFolderConfig{
		command: types.CommandData{
			Arguments: []any{
				"/test/project",
				"not a map",
			},
		},
		engine: engine,
	}

	_, err := cmd.Execute(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "config update must be a map")
}

type trackingClearPersister struct {
	persistence.ScanSnapshotPersister
	clearFolderCalls atomic.Int32
}

func (p *trackingClearPersister) ClearFolder(folderPath types.FilePath) {
	p.clearFolderCalls.Add(1)
	p.ScanSnapshotPersister.ClearFolder(folderPath)
}

func TestUpdateFolderConfig_RescanRespectsScanCtxAndTrackedByWorkspace(t *testing.T) {
	t.Cleanup(StopPendingRescanTimers)

	t.Run("active scanCtx routes through Workspace.ScanFolder and honors cancellation", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		conf := engine.GetConfiguration()
		resolver := testutil.DefaultConfigResolver(engine)

		sc := testutil.NewBlockingTestScanner()
		defer sc.CloseRelease()

		folderPath := types.PathKey(types.FilePath(t.TempDir()))
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{folderPath})
		conf.Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), true)

		scanNotifier := scanner.NewMockScanNotifier()
		scanPersister := &trackingClearPersister{ScanSnapshotPersister: persistence.NewNopScanPersister()}
		scanStateAggregator := scanstates.NewNoopStateAggregator()
		w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		folder := workspace.NewFolder(conf, engine.GetLogger(), folderPath, "project", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		w.AddFolder(folder)
		config.SetWorkspace(conf, w)

		scanCtx, scanCancel := context.WithCancel(t.Context())
		defer scanCancel()

		cmd, err := CreateFromCommandData(
			t.Context(),
			engine,
			types.CommandData{
				CommandId: types.UpdateFolderConfig,
				Arguments: []any{
					string(folderPath),
					map[string]any{"baseBranch": "develop"},
				},
			},
			nil, nil, nil, nil, nil, nil, nil, nil, nil, resolver, nil, nil,
			scanCtx,
		)
		require.NoError(t, err)

		reqCtx, reqCancel := context.WithCancel(t.Context())
		_, err = cmd.Execute(reqCtx)
		require.NoError(t, err)
		reqCancel()

		testsupport.RequireEventuallyClosed(t, sc.Started, 5*time.Second, time.Millisecond, "updateFolderConfig debounced rescan did not start")
		require.Equal(t, int32(1), scanPersister.clearFolderCalls.Load())

		gotCtx := sc.LastCtx()
		require.NotNil(t, gotCtx)
		assert.NoError(t, gotCtx.Err(), "canceling request context must not cancel debounced rescan")

		waitResult := make(chan bool, 1)
		go func() {
			waitResult <- w.StopAndWaitForScans(5 * time.Second)
		}()

		testsupport.RequireNeverReceive(t, waitResult, 20*time.Millisecond, time.Millisecond, "StopAndWaitForScans must wait for updateFolderConfig rescan")
		require.False(t, sc.HasReturned())

		scanCancel()
		assert.ErrorIs(t, gotCtx.Err(), context.Canceled, "canceling injected scanCtx must cancel updateFolderConfig rescan")

		sc.CloseRelease()
		got := testsupport.RequireEventuallyReceive(t, waitResult, 5*time.Second, time.Millisecond, "StopAndWaitForScans did not return after rescan finished")
		require.True(t, got)
		require.True(t, sc.HasReturned())
	})

	t.Run("superseding updateFolderConfig cancels in-flight scan", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		conf := engine.GetConfiguration()
		resolver := testutil.DefaultConfigResolver(engine)

		sc := testutil.NewBlockingTestScanner()
		defer sc.CloseRelease()

		folderPath := types.PathKey(types.FilePath(t.TempDir()))
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{folderPath})
		conf.Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), true)

		scanNotifier := scanner.NewMockScanNotifier()
		scanPersister := &trackingClearPersister{ScanSnapshotPersister: persistence.NewNopScanPersister()}
		scanStateAggregator := scanstates.NewNoopStateAggregator()
		w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		folder := workspace.NewFolder(conf, engine.GetLogger(), folderPath, "project", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		w.AddFolder(folder)
		config.SetWorkspace(conf, w)
		t.Cleanup(func() {
			StopPendingRescanTimers()
			sc.CloseRelease()
			require.True(t, w.StopAndWaitForScans(5*time.Second))
		})

		scanCtx, scanCancel := context.WithCancel(t.Context())
		defer scanCancel()

		cmd1, err := CreateFromCommandData(
			t.Context(),
			engine,
			types.CommandData{
				CommandId: types.UpdateFolderConfig,
				Arguments: []any{
					string(folderPath),
					map[string]any{"baseBranch": "develop"},
				},
			},
			nil, nil, nil, nil, nil, nil, nil, nil, nil, resolver, nil, nil,
			scanCtx,
		)
		require.NoError(t, err)

		_, err = cmd1.Execute(t.Context())
		require.NoError(t, err)

		testsupport.RequireEventuallyClosed(t, sc.Started, 5*time.Second, time.Millisecond, "first debounced rescan did not start")
		firstCtx := sc.LastCtx()
		require.NotNil(t, firstCtx)
		require.NoError(t, firstCtx.Err())

		cmd2, err := CreateFromCommandData(
			t.Context(),
			engine,
			types.CommandData{
				CommandId: types.UpdateFolderConfig,
				Arguments: []any{
					string(folderPath),
					map[string]any{"baseBranch": "main"},
				},
			},
			nil, nil, nil, nil, nil, nil, nil, nil, nil, resolver, nil, nil,
			scanCtx,
		)
		require.NoError(t, err)

		_, err = cmd2.Execute(t.Context())
		require.NoError(t, err)

		require.ErrorIs(t, firstCtx.Err(), context.Canceled, "superseding updateFolderConfig while scan #1 is in flight must cancel scan #1's context")
	})

	t.Run("canceling scanCtx before debounce fires skips ClearFolder and scan", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		conf := engine.GetConfiguration()
		resolver := testutil.DefaultConfigResolver(engine)

		sc := testutil.NewBlockingTestScanner()
		sc.CloseRelease()

		folderPath := types.PathKey(types.FilePath(t.TempDir()))
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{folderPath})
		conf.Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), true)

		scanNotifier := scanner.NewMockScanNotifier()
		scanPersister := &trackingClearPersister{ScanSnapshotPersister: persistence.NewNopScanPersister()}
		scanStateAggregator := scanstates.NewNoopStateAggregator()
		w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		folder := workspace.NewFolder(conf, engine.GetLogger(), folderPath, "project", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		w.AddFolder(folder)
		config.SetWorkspace(conf, w)
		t.Cleanup(func() { require.True(t, w.StopAndWaitForScans(5*time.Second)) })

		scanCtx, scanCancel := context.WithCancel(t.Context())

		cmd, err := CreateFromCommandData(
			t.Context(),
			engine,
			types.CommandData{
				CommandId: types.UpdateFolderConfig,
				Arguments: []any{
					string(folderPath),
					map[string]any{"baseBranch": "develop"},
				},
			},
			nil, nil, nil, nil, nil, nil, nil, nil, nil, resolver, nil, nil,
			scanCtx,
		)
		require.NoError(t, err)

		_, err = cmd.Execute(t.Context())
		require.NoError(t, err)

		scanCancel()

		require.Eventually(t, func() bool {
			rescanMu.Lock()
			defer rescanMu.Unlock()
			_, exists := pendingScans[folderPath]
			return !exists
		}, 3*time.Second, 10*time.Millisecond, "timer callback did not run and remove pendingScans entry")

		require.Equal(t, int32(0), scanPersister.clearFolderCalls.Load(), "canceled scanCtx must skip ClearFolder")
		testsupport.RequireNeverReceive(t, sc.Called, 50*time.Millisecond, time.Millisecond, "canceled scanCtx must prevent debounced rescan")
	})

	t.Run("already-canceled scanCtx never registers pendingScans", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		conf := engine.GetConfiguration()
		resolver := testutil.DefaultConfigResolver(engine)

		sc := testutil.NewBlockingTestScanner()
		sc.CloseRelease()

		folderPath := types.PathKey(types.FilePath(t.TempDir()))
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
		conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{folderPath})
		conf.Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), true)

		scanNotifier := scanner.NewMockScanNotifier()
		scanPersister := &trackingClearPersister{ScanSnapshotPersister: persistence.NewNopScanPersister()}
		scanStateAggregator := scanstates.NewNoopStateAggregator()
		w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		folder := workspace.NewFolder(conf, engine.GetLogger(), folderPath, "project", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
		w.AddFolder(folder)
		config.SetWorkspace(conf, w)
		t.Cleanup(func() { require.True(t, w.StopAndWaitForScans(5*time.Second)) })

		scanCtx, scanCancel := context.WithCancel(t.Context())
		scanCancel()

		cmd, err := CreateFromCommandData(
			t.Context(),
			engine,
			types.CommandData{
				CommandId: types.UpdateFolderConfig,
				Arguments: []any{
					string(folderPath),
					map[string]any{"baseBranch": "develop"},
				},
			},
			nil, nil, nil, nil, nil, nil, nil, nil, nil, resolver, nil, nil,
			scanCtx,
		)
		require.NoError(t, err)

		_, err = cmd.Execute(t.Context())
		require.NoError(t, err)

		rescanMu.Lock()
		_, exists := pendingScans[folderPath]
		rescanMu.Unlock()
		require.False(t, exists, "already-canceled scanCtx must not register pendingScans entry")
		require.Equal(t, int32(0), scanPersister.clearFolderCalls.Load())
		testsupport.RequireNeverReceive(t, sc.Called, 50*time.Millisecond, time.Millisecond, "already-canceled scanCtx must not launch rescan")
	})
}
