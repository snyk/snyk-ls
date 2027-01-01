/*
 * © 2024 Snyk Limited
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
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	"github.com/snyk/snyk-ls/internal/types/mock_types"
)

func Test_ClearCache_DeleteAll_NoError(t *testing.T) {
	engine := testutil.UnitTest(t)

	// Arrange
	sc := &scanner.TestScanner{}
	scanNotifier := scanner.NewMockScanNotifier()
	scanPersister := persistence.NewGitPersistenceProvider(engine.GetLogger(), engine.GetConfiguration())
	scanStateAggregator := scanstates.NewNoopStateAggregator()
	resolver := types.NewConfigResolver(engine.GetLogger())
	w := workspace.New(engine.GetConfiguration(), engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	folder := workspace.NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("dummy"), "dummy", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	w.AddFolder(folder)
	config.SetWorkspace(engine.GetConfiguration(), w)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), false)

	clearCacheCommand := setupClearCacheCommand(t, "", "", engine)

	// Execute the command
	_, err := clearCacheCommand.Execute(t.Context())

	// Assert
	assert.NoError(t, err)
}

func setupClearCacheCommand(t *testing.T, folderUri, cacheType string, engine workflow.Engine) clearCache {
	t.Helper()
	clearCacheCmd := clearCache{
		command: types.CommandData{Arguments: []interface{}{folderUri, cacheType}},
		engine:  engine,
		scanCtx: t.Context(),
	}
	return clearCacheCmd
}

func Test_ClearCache_RoutesRescanThroughWorkspaceScanFolder(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	sc := testutil.NewBlockingTestScanner()
	defer sc.CloseRelease()

	scanNotifier := scanner.NewMockScanNotifier()
	scanPersister := persistence.NewNopScanPersister()
	scanStateAggregator := scanstates.NewNoopStateAggregator()
	resolver := testutil.DefaultConfigResolver(engine)
	folderPath := types.PathKey(types.FilePath(t.TempDir()))

	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{folderPath})
	conf.Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), true)

	w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	folder := workspace.NewFolder(conf, engine.GetLogger(), folderPath, "dummy", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	w.AddFolder(folder)
	config.SetWorkspace(conf, w)

	clearCacheCommand := setupClearCacheCommand(t, "", "inMemory", engine)
	_, err := clearCacheCommand.Execute(t.Context())
	require.NoError(t, err)

	testsupport.RequireEventuallyClosed(t, sc.Started, 5*time.Second, time.Millisecond, "rescan did not start")
	testsupport.RequireEventuallyReceive(t, sc.Called, 5*time.Second, time.Millisecond, "rescan was not recorded")

	waitResult := make(chan bool, 1)
	go func() {
		waitResult <- w.StopAndWaitForScans(5 * time.Second)
	}()

	testsupport.RequireNeverReceive(t, waitResult, 20*time.Millisecond, time.Millisecond, "StopAndWaitForScans returned before ClearCache rescan finished")
	require.False(t, sc.HasReturned())

	sc.CloseRelease()

	got := testsupport.RequireEventuallyReceive(t, waitResult, 5*time.Second, time.Millisecond, "StopAndWaitForScans did not return after ClearCache rescan finished")
	require.True(t, got)
	require.True(t, sc.HasReturned())

	_, err = clearCacheCommand.Execute(t.Context())
	require.NoError(t, err)
	testsupport.RequireNeverReceive(t, sc.Called, 50*time.Millisecond, time.Millisecond, "ClearCache must not launch rescans after StopAndWaitForScans")
}

func Test_ClearCache_NilScanCtxFallsBackToWithoutCancel(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	sc := testutil.NewBlockingTestScanner()
	defer sc.CloseRelease()

	scanNotifier := scanner.NewMockScanNotifier()
	scanPersister := persistence.NewNopScanPersister()
	scanStateAggregator := scanstates.NewNoopStateAggregator()
	resolver := testutil.DefaultConfigResolver(engine)
	folderPath := types.PathKey(types.FilePath(t.TempDir()))

	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{folderPath})
	conf.Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), true)

	w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	folder := workspace.NewFolder(conf, engine.GetLogger(), folderPath, "dummy", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	w.AddFolder(folder)
	config.SetWorkspace(conf, w)
	t.Cleanup(func() {
		sc.CloseRelease()
		require.True(t, w.StopAndWaitForScans(5*time.Second))
	})

	cmd := clearCache{
		command: types.CommandData{Arguments: []any{"", "inMemory"}},
		engine:  engine,
	}

	reqCtx, reqCancel := context.WithCancel(t.Context())
	_, err := cmd.Execute(reqCtx)
	require.NoError(t, err)
	reqCancel()

	testsupport.RequireEventuallyClosed(t, sc.Started, 5*time.Second, time.Millisecond, "rescan did not start with nil scanCtx fallback")
	require.NotNil(t, sc.LastCtx())
	assert.NoError(t, sc.LastCtx().Err(), "fallback scan context must detach from canceled request context")
}

type nonLauncherCommandWorkspace struct {
	types.Workspace
}

func Test_ClearCache_CanceledScanCtxSkipsRescanForNonLauncherWorkspace(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	ctrl := gomock.NewController(t)
	folderPath := types.PathKey(types.FilePath(t.TempDir()))
	mockFolder := mock_types.NewMockFolder(ctrl)
	mockFolder.EXPECT().Path().Return(folderPath).AnyTimes()
	mockFolder.EXPECT().IsTrusted().Return(true).AnyTimes()
	mockFolder.EXPECT().Clear().Times(1)
	mockFolder.EXPECT().IsAutoScanEnabled().Return(true).Times(1)
	mockFolder.EXPECT().ScanFolder(gomock.Any()).Times(0)

	scanNotifier := scanner.NewMockScanNotifier()
	scanPersister := persistence.NewNopScanPersister()
	scanStateAggregator := scanstates.NewNoopStateAggregator()
	resolver := testutil.DefaultConfigResolver(engine)

	w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), scanner.NewTestScanner(), nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	w.AddFolder(mockFolder)
	config.SetWorkspace(conf, nonLauncherCommandWorkspace{Workspace: w})

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	cmd := clearCache{
		command: types.CommandData{Arguments: []any{"", "inMemory"}},
		engine:  engine,
		scanCtx: canceledCtx,
	}

	_, err := cmd.Execute(t.Context())
	require.NoError(t, err)
}
