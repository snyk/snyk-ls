/*
 * © 2025-2026 Snyk Limited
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

// Package scanner defines the scanner interface and common functionality used in all scanners
package scanner

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/gosimple/hashdir"
	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/pkg/configuration"

	"github.com/snyk/snyk-ls/infrastructure/utils"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/vcs"
)

var (
	ErrMissingDeltaReference = errors.New(utils.ErrNoReferenceBranch)
	ErrBaseBranchNotFound    = errors.New(utils.ErrBaseBranchNotFound)
	ErrNotGitRepo            = errors.New(utils.ErrNotGitRepo)
)

func (sc *DelegatingConcurrentScanner) scanBaseBranch(ctx context.Context, s types.ProductScanner, folderConfig *types.FolderConfig, checkoutHandler *vcs.CheckoutHandler) error {
	logger := sc.engine.GetLogger().With().
		Str("method", "scanBaseBranch").
		Str("product", string(s.Product())).
		Logger()

	if folderConfig == nil {
		return errors.New("folder config is required")
	}

	if err := types.ValidatePathStrict(folderConfig.FolderPath); err != nil {
		logger.Error().Err(err).Str("path", string(folderConfig.FolderPath)).Msg("invalid folder path")
		return err
	}

	referenceFolderPath, err := sc.validatedReferenceFolderPath(folderConfig, &logger)
	if err != nil {
		return err
	}

	folderPath := folderConfig.FolderPath
	baseFolderPath := referenceFolderPath

	// Enrich logger with folderPath now that we have it
	logger = logger.With().Str("folderPath", string(folderPath)).Logger()

	logger.Debug().Msg("scanBaseBranch: starting reference/base branch scan")
	if err = sc.deltaReferenceErr(folderConfig); err != nil {
		return err
	}
	persistHash, err := sc.getPersistHash(folderConfig)
	if err != nil {
		return err
	}

	// we only scan if needed
	snapshotExists := sc.scanPersister.Exists(folderPath, persistHash, s.Product())
	if snapshotExists {
		logger.Debug().Msg("scanBaseBranch: snapshot exists, skipping scan")
		return nil
	}

	// only clone if reference folder not given
	if baseFolderPath == "" {
		logger.Debug().Msg("scanBaseBranch: cloning base branch for scan")
		err = sc.cloneForBaseScan(folderConfig, checkoutHandler)
		if err != nil {
			return err
		}
		baseFolderPath = checkoutHandler.BaseFolderPath()
		if isMissingOnBaseBranch(baseFolderPath) {
			// The workspace subfolder doesn't exist on the base branch, so every current issue is new.
			logger.Debug().Str("baseFolderPath", string(baseFolderPath)).Msg("scanBaseBranch: folder missing on base branch, persisting empty baseline")
			sc.persistScanResults(folderConfig, []types.Issue{}, s)
			return nil
		}
	} else {
		logger.Debug().
			Str("referenceFolderPath", string(baseFolderPath)).
			Msg("scanBaseBranch: using provided reference folder")
	}

	// Now that we know baseFolderPath, enrich the logger with it
	logger = logger.With().Str("baseFolderPath", string(baseFolderPath)).Logger()

	// prepare the scan directory with the pre-scan command
	err = sc.executePreScanCommand(ctx, sc.engine, s.Product(), folderConfig, baseFolderPath, false)
	if err != nil {
		logger.Err(err).Send()
		return err
	}

	// scan
	var results []types.Issue
	logger.Debug().Msg("scanBaseBranch: scanning reference folder")
	baseScanConfig := *folderConfig
	baseScanConfig.FolderPath = baseFolderPath
	inheritFolderConfig(folderConfig, baseFolderPath)
	// Put the modified config in context for the base scan
	baseScanCtx := ctx2.NewContextWithFolderConfig(ctx, &baseScanConfig)
	results, err = s.Scan(baseScanCtx, baseFolderPath)
	if err != nil {
		logger.Error().Err(err).Msgf("skipping base scan persistence in %s %v", folderPath, err)
		return err
	}

	sc.persistScanResults(folderConfig, results, s)

	return nil
}

// inheritFolderConfig skips open workspace folders: their keys are persisted, so a copy would overwrite them on disk.
func inheritFolderConfig(folderConfig *types.FolderConfig, referencePath types.FilePath) {
	conf := folderConfig.Conf()
	if conf == nil || isWorkspaceFolder(conf, referencePath) {
		return
	}
	types.CopyFolderConfigValues(conf, folderConfig.FolderPath, referencePath)
}

func isWorkspaceFolder(conf configuration.Configuration, path types.FilePath) bool {
	w, ok := conf.Get(types.SettingWorkspace).(types.Workspace)
	if !ok || w == nil {
		return false
	}
	key := string(types.PathKey(path))
	for _, f := range w.Folders() {
		// configuration keys are case-insensitive, so a case variant would still overwrite the folder's values
		if strings.EqualFold(string(types.PathKey(f.Path())), key) {
			return true
		}
	}
	return false
}

func (sc *DelegatingConcurrentScanner) validatedReferenceFolderPath(folderConfig *types.FolderConfig, logger *zerolog.Logger) (types.FilePath, error) {
	var referenceFolderPath types.FilePath
	if val, _ := sc.configResolver.GetValue(types.SettingReferenceFolder, folderConfig); val != nil {
		if s, ok := val.(string); ok {
			referenceFolderPath = types.FilePath(s)
		}
	}
	if referenceFolderPath != "" {
		if err := types.ValidatePathLenient(referenceFolderPath); err != nil {
			logger.Error().Err(err).Str("referencePath", string(referenceFolderPath)).Msg("invalid reference folder path")
			return "", err
		}
	}
	return referenceFolderPath, nil
}

func isMissingOnBaseBranch(baseFolderPath types.FilePath) bool {
	_, err := os.Stat(string(baseFolderPath))
	return errors.Is(err, os.ErrNotExist)
}

// deltaReferenceErr returns nil when the folder has a usable delta reference. It doesn't hash the
// reference folder, which takes seconds on a large tree.
func (sc *DelegatingConcurrentScanner) deltaReferenceErr(folderConfig *types.FolderConfig) error {
	if sc.configResolver.GetString(types.SettingReferenceFolder, folderConfig) != "" {
		return nil
	}
	repo, err := git.PlainOpenWithOptions(string(folderConfig.FolderPath), &git.PlainOpenOptions{DetectDotGit: true})
	if errors.Is(err, git.ErrRepositoryNotExists) {
		return ErrNotGitRepo
	}
	if err != nil {
		return err
	}
	baseBranch := sc.configResolver.GetString(types.SettingBaseBranch, folderConfig)
	if baseBranch == "" {
		return ErrMissingDeltaReference
	}
	_, err = repo.Reference(plumbing.NewBranchReferenceName(baseBranch), true)
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return ErrBaseBranchNotFound
	}
	return err
}

func (sc *DelegatingConcurrentScanner) deltaReferenceErrIfEnabled(folderConfig *types.FolderConfig) error {
	if !sc.configResolver.IsDeltaFindingsEnabledForFolder(folderConfig) {
		return nil
	}
	return sc.deltaReferenceErr(folderConfig)
}

// markReferenceStateBeforePublish runs before the working-tree publish, which sends the reference
// state with delta on, so the result never carries the previous scan's reference outcome.
func (sc *DelegatingConcurrentScanner) markReferenceStateBeforePublish(folderPath types.FilePath, p product.Product, isFullScan bool, refErr error) {
	switch {
	case refErr != nil:
		sc.scanStateAggregator.SetScanDone(folderPath, p, true, refErr)
	case isFullScan:
		sc.scanStateAggregator.SetScanInProgress(folderPath, p, true)
	}
}

func referenceScanErrLevel(err error) zerolog.Level {
	if utils.IsNonFailingScanError(err.Error()) {
		return zerolog.DebugLevel
	}
	return zerolog.ErrorLevel
}

func (sc *DelegatingConcurrentScanner) persistScanResults(
	folderConfig *types.FolderConfig,
	results []types.Issue,
	s types.ProductScanner,
) {
	logger := sc.engine.GetLogger().With().Str("method", "persistScanResults").Logger()
	folderPath := folderConfig.FolderPath
	defer logger.Info().Msgf("finished persisting issues for %s", folderPath)

	persistHash, err := sc.getPersistHash(folderConfig)
	if err != nil {
		logger.Error().Err(err).Msgf("failed to persist issues for %s", folderPath)
		return
	}

	err = sc.scanPersister.Add(folderPath, persistHash, results, s.Product())
	if err != nil {
		logger.Error().Err(err).Msg(string("could not persist issue list for folder: " + folderPath))
	}
}

func (sc *DelegatingConcurrentScanner) getPersistHash(folderConfig *types.FolderConfig) (string, error) {
	logger := sc.engine.GetLogger().With().Str("method", "getPersistHash").Logger()
	var referenceFolderPath types.FilePath
	var baseBranch string
	if val, _ := sc.configResolver.GetValue(types.SettingReferenceFolder, folderConfig); val != nil {
		if s, ok := val.(string); ok {
			referenceFolderPath = types.FilePath(s)
		}
	}
	if val, _ := sc.configResolver.GetValue(types.SettingBaseBranch, folderConfig); val != nil {
		if s, ok := val.(string); ok {
			baseBranch = s
		}
	}

	var persistHash string
	var err error
	if referenceFolderPath != "" {
		// this is not a performance problem
		// jdk repository hashing (2.1 GB with lots of files) takes 5.9s on a Mac M3 Pro
		persistHash, err = hashdir.Make(string(referenceFolderPath), "sha256")
		if err == nil {
			logger.Debug().
				Str("referenceFolderPath", string(referenceFolderPath)).
				Str("persistHash", persistHash).
				Msg("using directory hash as baseline identifier")
		}
	} else if baseBranch != "" {
		persistHash, err = vcs.HeadRefHashForBranch(&logger, folderConfig.FolderPath, baseBranch)
		if err == nil {
			logger.Debug().
				Str("baseBranch", baseBranch).
				Str("persistHash", persistHash).
				Msg("using commit hash as baseline identifier")
		}
	} else {
		return "", ErrMissingDeltaReference
	}
	return persistHash, err
}

func (sc *DelegatingConcurrentScanner) cloneForBaseScan(folderConfig *types.FolderConfig, checkoutHandler *vcs.CheckoutHandler) error {
	logger := sc.engine.GetLogger().With().Str("method", "cloneForBaseScan").Logger()
	folderPath := folderConfig.FolderPath

	err := checkoutHandler.CheckoutBaseBranch(&logger, folderConfig)
	if err != nil {
		logger.Error().Err(err).Msgf("couldn't check out base branch for folderPath %s", folderPath)
		return err
	}
	return nil
}
