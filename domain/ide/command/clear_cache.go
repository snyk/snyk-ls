/*
 * © 2024-2026 Snyk Limited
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

// Package command implements the commands available for IDEs
package command

import (
	"context"
	"fmt"
	"net/url"

	"github.com/rs/zerolog"
	"github.com/sourcegraph/go-lsp"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/internal/types"
)

type clearCache struct {
	command types.CommandData
	engine  workflow.Engine
	// scanCtx is the server-lifetime context. Background scan goroutines started by
	// purgeInMemoryCache use it so they are canceled on shutdown [IDE-2036].
	scanCtx context.Context
}

func (cmd *clearCache) Command() types.CommandData {
	return cmd.command
}

// Execute Deletes persisted, inMemory Cache or both.
// Parameters: folderUri either folder Uri or empty for all folders
// cacheType: either inMemory or persisted or empty for both.
func (cmd *clearCache) Execute(ctx context.Context) (any, error) {
	logger := cmd.engine.GetLogger().With().Str("method", "clearCache.Execute").Logger()
	args := cmd.command.Arguments
	var parsedFolderUri *lsp.DocumentURI
	folderURI, ok := args[0].(string)
	if !ok {
		return nil, fmt.Errorf("invalid folder URI")
	}

	if folderURI != "" {
		decodedPath, err := url.PathUnescape(folderURI)
		if err != nil {
			logger.Error().Err(err).Msgf("could not decode folder Uri %s", folderURI)
			return nil, err
		}
		uri := lsp.DocumentURI(decodedPath)
		parsedFolderUri = &uri
	}

	cacheType, ok := args[1].(string)
	if !ok {
		return nil, fmt.Errorf("invalid cache URI")
	}

	conf := cmd.engine.GetConfiguration()
	switch cacheType {
	case "":
		cmd.purgeInMemoryCache(ctx, &logger, conf, parsedFolderUri)
		cmd.purgePersistedCache(&logger, conf, parsedFolderUri)
	case "inMemory":
		cmd.purgeInMemoryCache(ctx, &logger, conf, parsedFolderUri)
	case "persisted":
		cmd.purgePersistedCache(&logger, conf, parsedFolderUri)
	}

	return nil, nil
}

type folderScanLauncher interface {
	ScanFolder(ctx context.Context, folder types.Folder)
}

func launchCommandFolderScan(scanCtx context.Context, ws types.Workspace, folder types.Folder) {
	if folder == nil || scanCtx == nil || scanCtx.Err() != nil {
		return
	}
	if launcher, ok := ws.(folderScanLauncher); ok {
		launcher.ScanFolder(scanCtx, folder)
		return
	}
	go folder.ScanFolder(scanCtx)
}

func (cmd *clearCache) purgeInMemoryCache(ctx context.Context, logger *zerolog.Logger, conf configuration.Configuration, folderUri *lsp.DocumentURI) {
	scanCtx := cmd.scanCtx
	if scanCtx == nil {
		scanCtx = context.WithoutCancel(ctx)
	}
	ws := config.GetWorkspace(conf)
	trusted, _ := ws.GetFolderTrust()
	for _, folder := range trusted {
		if folderUri != nil && *folderUri != folder.Uri() {
			continue
		}
		logger.Info().Msgf("deleting in-memory cache for folder %s", folder.Path())
		folder.Clear()
		if folder.IsAutoScanEnabled() {
			launchCommandFolderScan(scanCtx, ws, folder)
		}
	}
}

func (cmd *clearCache) purgePersistedCache(logger *zerolog.Logger, conf configuration.Configuration, folderUri *lsp.DocumentURI) {
	var folderList []types.FilePath
	ws := config.GetWorkspace(conf)
	clearerExister := ws.GetScanSnapshotClearerExister()
	if clearerExister == nil {
		logger.Error().Msgf("could not find scan persister")
		return
	}
	for _, folder := range ws.Folders() {
		if folderUri != nil && *folderUri != folder.Uri() {
			continue
		}
		folderList = append(folderList, folder.Path())
	}
	logger.Info().Msgf("deleting perrsisted cache for folders %v", folderList)
	clearerExister.Clear(folderList, false)
}
