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
	"path/filepath"
	"testing"
	"time"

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
)

// newTrustCommand builds a trustWorkspaceFoldersCommand wired to the test engine.
// Note: no notifier field — Execute sends trust notifications via ws.TrustFoldersAndScan,
// which uses the workspace's own notifier; this command has no need for one.
func newTrustCommand(engine workflow.Engine, args ...any) *trustWorkspaceFoldersCommand {
	return &trustWorkspaceFoldersCommand{
		command:        types.CommandData{CommandId: types.TrustWorkspaceFoldersCommand, Arguments: args},
		engine:         engine,
		configResolver: testutil.DefaultConfigResolver(engine),
	}
}

func TestTrustWorkspaceFolders_PerFolder_TrustsOnlyGivenFolder(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)

	f1 := types.PathKey("folder-one")
	f2 := types.PathKey("folder-two")
	setupToggleWorkspaceFolders(t, engine, f1, f2)

	cmd := newTrustCommand(engine, string(f1))
	_, err := cmd.Execute(t.Context())
	require.NoError(t, err)

	trusted := types.GetGlobalSliceFilePath(conf, types.SettingTrustedFolders)
	assert.Contains(t, trusted, f1, "the requested folder should be trusted")
	assert.NotContains(t, trusted, f2, "other untrusted folders must be left alone")
}

func TestTrustWorkspaceFolders_NoArg_TrustsAllUntrusted(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)

	f1 := types.PathKey("folder-one")
	f2 := types.PathKey("folder-two")
	setupToggleWorkspaceFolders(t, engine, f1, f2)

	cmd := newTrustCommand(engine)
	_, err := cmd.Execute(t.Context())
	require.NoError(t, err)

	trusted := types.GetGlobalSliceFilePath(conf, types.SettingTrustedFolders)
	assert.Contains(t, trusted, f1)
	assert.Contains(t, trusted, f2)
}

func TestTrustWorkspaceFolders_UnknownPath_TrustsNothing(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)

	f1 := types.PathKey("folder-one")
	setupToggleWorkspaceFolders(t, engine, f1)

	cmd := newTrustCommand(engine, "/not/a/workspace/folder")
	_, err := cmd.Execute(t.Context())
	require.NoError(t, err)

	trusted := types.GetGlobalSliceFilePath(conf, types.SettingTrustedFolders)
	assert.NotContains(t, trusted, f1, "an unmatched folder-path arg must not trust any folder")
}

// TestTrustWorkspaceFolders_MalformedArg_TrustsNothing guards against a
// present-but-wrong-typed argument (e.g. an object) falling through to
// trust-all. The safe path is to trust nothing. (IDE-1882)
func TestTrustWorkspaceFolders_MalformedArg_TrustsNothing(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)

	f1 := types.PathKey("folder-one")
	setupToggleWorkspaceFolders(t, engine, f1)

	// Pass a non-string argument (a map) — the command must not trust all folders.
	cmd := newTrustCommand(engine, map[string]any{"path": string(f1)})
	_, err := cmd.Execute(t.Context())
	require.NoError(t, err)

	trusted := types.GetGlobalSliceFilePath(conf, types.SettingTrustedFolders)
	assert.Empty(t, trusted, "a non-string argument must not cause trust-all fallthrough")
}

// TestTrustWorkspaceFolders_TrailingSlash_MatchesFolder guards against a
// folder-path argument with a trailing slash failing to match. workspace.NewFolder
// stores paths pre-normalised (via PathKey), so the stored path has no trailing
// slash. filterFoldersByPath must apply PathKey to the incoming argument to close
// that gap. (IDE-1882)
func TestTrustWorkspaceFolders_TrailingSlash_MatchesFolder(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)

	// Register with a trailing-slash raw path — NewFolder normalises it to
	// "/repo/my-project" on store, so the stored path has no trailing slash.
	rawPath := types.FilePath("/repo/my-project/")
	setupToggleWorkspaceFolders(t, engine, rawPath)

	// Send the arg WITH a trailing slash (mimicking what the IDE might echo back).
	// filterFoldersByPath must normalise the arg with PathKey to match the stored path.
	cmd := newTrustCommand(engine, string(rawPath))
	_, err := cmd.Execute(t.Context())
	require.NoError(t, err)

	trusted := types.GetGlobalSliceFilePath(conf, types.SettingTrustedFolders)
	// Normalise stored separators to forward slashes before comparing so the
	// assertion holds on Windows too: paths are stored via PathKey, which runs
	// filepath.Clean and yields backslash separators there. The oracle stays a
	// hardcoded literal, independent of the function under test.
	var trustedSlash []types.FilePath
	for _, p := range trusted {
		trustedSlash = append(trustedSlash, types.FilePath(filepath.ToSlash(string(p))))
	}
	assert.Contains(t, trustedSlash, types.FilePath("/repo/my-project"), "trailing-slash argument must match and trust the folder")
}

func TestTrustWorkspaceFolders_TrustDisabled_NoOp(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), false)

	f1 := types.PathKey("folder-one")
	setupToggleWorkspaceFolders(t, engine, f1)

	cmd := newTrustCommand(engine)
	_, err := cmd.Execute(t.Context())
	require.NoError(t, err)

	trusted := types.GetGlobalSliceFilePath(conf, types.SettingTrustedFolders)
	assert.Empty(t, trusted, "with trust disabled the command must do nothing")
}

type trustScanCtxCaptureScanner struct {
	*scanner.TestScanner
	captured chan context.Context
}

func (s *trustScanCtxCaptureScanner) Scan(ctx context.Context, _ types.FilePath, _ types.ScanResultProcessor, _ types.PostAction) {
	s.captured <- ctx
}

func TestTrustWorkspaceFolders_UsesInjectedScanCtx(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)

	sc := &trustScanCtxCaptureScanner{
		TestScanner: scanner.NewTestScanner(),
		captured:    make(chan context.Context, 1),
	}
	resolver := testutil.DefaultConfigResolver(engine)
	scanNotifier := scanner.NewMockScanNotifier()
	scanPersister := persistence.NewNopScanPersister()
	scanStateAggregator := scanstates.NewNoopStateAggregator()
	w := workspace.New(conf, engine.GetLogger(), performance.NewInstrumentor(), sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine)
	f1 := types.PathKey(types.FilePath(t.TempDir()))
	w.AddFolder(workspace.NewFolder(conf, engine.GetLogger(), f1, "folder-one", sc, nil, scanNotifier, notification.NewMockNotifier(), scanPersister, scanStateAggregator, featureflag.NewFakeService(), resolver, engine))
	config.SetWorkspace(conf, w)
	t.Cleanup(func() { require.True(t, w.StopAndWaitForScans(5*time.Second)) })

	scanCtx, scanCancel := context.WithCancel(t.Context())
	defer scanCancel()

	cmd, err := CreateFromCommandData(
		t.Context(),
		engine,
		types.CommandData{CommandId: types.TrustWorkspaceFoldersCommand},
		nil, nil, nil, nil, nil, nil, nil, nil, nil, resolver, nil, nil,
		scanCtx,
	)
	require.NoError(t, err)

	reqCtx, reqCancel := context.WithCancel(t.Context())
	_, err = cmd.Execute(reqCtx)
	require.NoError(t, err)
	reqCancel()

	gotCtx := testsupport.RequireEventuallyReceive(t, sc.captured, 5*time.Second, time.Millisecond, "trust scan did not start")
	assert.NoError(t, gotCtx.Err(), "canceling per-request ctx must not cancel trust scan")

	scanCancel()
	assert.ErrorIs(t, gotCtx.Err(), context.Canceled, "canceling server scanCtx must cancel trust scan")
}
