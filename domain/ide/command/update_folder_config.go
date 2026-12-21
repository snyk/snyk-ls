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
	"fmt"
	"sync"
	"time"

	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/internal/types"
)

type pendingRescan struct {
	timer  *time.Timer
	cancel context.CancelFunc
}

var (
	rescanMu     sync.Mutex                                //nolint:gochecknoglobals // required guard for mutable package state
	pendingScans = make(map[types.FilePath]*pendingRescan) //nolint:gochecknoglobals // legacy process-global state
)

// StopPendingRescanTimers stops all pending debounced rescan timers,
// cancels any in-flight scans, and clears the map.
func StopPendingRescanTimers() {
	rescanMu.Lock()
	defer rescanMu.Unlock()
	for path, p := range pendingScans {
		p.timer.Stop()
		p.cancel()
		delete(pendingScans, path)
	}
}

// updateFolderConfig handles the snyk.updateFolderConfig command.
// It receives a folder path and a partial config update (PATCH semantics)
// from the tree view JS bridge, applies the update to the stored folder config,
// clears the scan cache when delta-related settings change, and triggers a rescan.
//
// This enables the HTML tree view to update folder config (e.g., base branch
// for delta scanning) without requiring the IDE to send a DidChangeConfiguration
// notification through the LSP protocol.
//
// Arguments:
//
//	args[0] = folderPath (string)
//	args[1] = configUpdate (map[string]any) — supported keys: "baseBranch", "referenceFolderPath"
type updateFolderConfig struct {
	command        types.CommandData
	engine         workflow.Engine
	configResolver types.ConfigResolverInterface
	scanCtx        context.Context
}

func (cmd *updateFolderConfig) Command() types.CommandData {
	return cmd.command
}

func (cmd *updateFolderConfig) Execute(ctx context.Context) (any, error) {
	folderPath, configUpdate, err := cmd.parseArgs()
	if err != nil {
		return nil, err
	}

	orig := config.GetFolderConfigFromEngine(cmd.engine, cmd.configResolver, folderPath, cmd.engine.GetLogger())
	if orig == nil {
		return nil, fmt.Errorf("no folder config found for %s", folderPath)
	}

	fc := orig.Clone()
	changed := cmd.applyConfigUpdate(fc, folderPath, configUpdate)
	if !changed {
		return true, nil
	}

	cmd.clearCacheAndRescan(ctx, folderPath)
	return true, nil
}

func (cmd *updateFolderConfig) parseArgs() (types.FilePath, map[string]any, error) {
	args := cmd.command.Arguments
	if len(args) < 2 {
		return "", nil, fmt.Errorf("expected 2 arguments [folderPath, configUpdate], got %d", len(args))
	}

	folderPathStr, ok := args[0].(string)
	if !ok || folderPathStr == "" {
		return "", nil, fmt.Errorf("empty folder path")
	}

	configUpdate, ok := args[1].(map[string]any)
	if !ok {
		return "", nil, fmt.Errorf("config update must be a map, got %T", args[1])
	}

	return types.FilePath(folderPathStr), configUpdate, nil
}

func (cmd *updateFolderConfig) applyConfigUpdate(
	fc *types.FolderConfig,
	folderPath types.FilePath,
	configUpdate map[string]any,
) bool {
	logger := cmd.engine.GetLogger().With().Str("method", "updateFolderConfig.applyConfigUpdate").Logger()
	changed := false

	_, hasBranch := configUpdate["baseBranch"]
	_, hasRef := configUpdate["referenceFolderPath"]
	if hasBranch && hasRef {
		logger.Warn().Str("folderPath", string(folderPath)).
			Msg("config update contains both baseBranch and referenceFolderPath; referenceFolderPath takes precedence")
	}

	conf := fc.Conf()
	if conf == nil {
		return changed
	}
	fp := string(types.PathKey(folderPath))
	setUser := func(name string, val any) {
		conf.Set(configresolver.UserFolderKey(fp, name), &configresolver.LocalConfigField{Value: val, Changed: true})
	}

	// referenceFolderPath takes precedence: if both keys are present, skip baseBranch.
	if refFolder, exists := configUpdate["referenceFolderPath"]; exists {
		if refStr, ok := refFolder.(string); ok && types.FilePath(refStr) != fc.ReferenceFolderPath() {
			logger.Info().Str("folderPath", string(folderPath)).
				Str("oldReferenceFolderPath", string(fc.ReferenceFolderPath())).
				Str("newReferenceFolderPath", refStr).
				Msg("updating reference folder path from tree view")
			setUser(types.SettingReferenceFolder, refStr)
			conf.Unset(configresolver.UserFolderKey(fp, types.SettingBaseBranch))
			conf.Unset(configresolver.UserFolderKey(fp, types.SettingReferenceBranch))
			changed = true
		}
	} else if baseBranch, exists := configUpdate["baseBranch"]; exists {
		if branchStr, ok := baseBranch.(string); ok && branchStr != fc.BaseBranch() {
			logger.Info().Str("folderPath", string(folderPath)).
				Str("oldBaseBranch", fc.BaseBranch()).
				Str("newBaseBranch", branchStr).
				Msg("updating base branch from tree view")
			setUser(types.SettingBaseBranch, branchStr)
			setUser(types.SettingReferenceBranch, branchStr)
			conf.Unset(configresolver.UserFolderKey(fp, types.SettingReferenceFolder))
			changed = true
		}
	}

	return changed
}

type scanRunner interface {
	RunScan(ctx context.Context, fn func()) bool
}

func (cmd *updateFolderConfig) clearCacheAndRescan(ctx context.Context, folderPath types.FilePath) {
	ws := config.GetWorkspace(cmd.engine.GetConfiguration())
	if ws == nil {
		return
	}

	folder := ws.GetFolderContaining(folderPath)
	if folder == nil {
		return
	}

	baseCtx := cmd.scanCtx
	if baseCtx == nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	if baseCtx.Err() != nil {
		return
	}

	rescanMu.Lock()
	defer rescanMu.Unlock()

	if baseCtx.Err() != nil {
		return
	}

	if prev, exists := pendingScans[folderPath]; exists {
		prev.timer.Stop()
		prev.cancel()
	}

	// Derive a cancellable context that survives the LSP request lifetime
	// but is canceled on server shutdown or when a newer config update supersedes this one.
	scanCtx, cancelScan := context.WithCancel(baseCtx)

	var timer *time.Timer
	cleanup := func() {
		cancelScan()
		rescanMu.Lock()
		if cur, ok := pendingScans[folderPath]; ok && cur.timer == timer {
			delete(pendingScans, folderPath)
		}
		rescanMu.Unlock()
	}
	run := func() {
		defer cleanup()
		if scanCtx.Err() != nil {
			return
		}
		if clearer := ws.GetScanSnapshotClearerExister(); clearer != nil {
			clearer.ClearFolder(folderPath)
		}
		folder.ScanFolder(scanCtx)
	}
	timer = time.AfterFunc(1*time.Second, func() {
		if runner, ok := ws.(scanRunner); ok {
			if !runner.RunScan(scanCtx, run) {
				cleanup()
			}
			return
		}
		run()
	})
	pendingScans[folderPath] = &pendingRescan{timer: timer, cancel: cancelScan}
}
