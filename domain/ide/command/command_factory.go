/*
 * © 2023-2026 Snyk Limited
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

	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/domain/ide/treeview"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/domain/snyk/remediation"
	"github.com/snyk/snyk-ls/infrastructure/authentication"
	"github.com/snyk/snyk-ls/infrastructure/cli"
	"github.com/snyk/snyk-ls/infrastructure/code"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/infrastructure/learn"
	"github.com/snyk/snyk-ls/infrastructure/snyk_api"
	noti "github.com/snyk/snyk-ls/internal/notification"
	"github.com/snyk/snyk-ls/internal/types"
)

// CreateFromCommandData gets a command based on the given parameters that can be passed to the CommandService.
// scanCtx is the server-lifetime context injected into scan commands so their background goroutines are
// canceled on shutdown rather than running forever on context.Background() [IDE-2036].
//
// nolint: gocyclo, nolintlint // this is a factory, it's ok to have high cyclomatic complexity here
func CreateFromCommandData(
	ctx context.Context,
	engine workflow.Engine,
	commandData types.CommandData,
	srv types.Server,
	authService authentication.AuthenticationService,
	featureFlagService featureflag.Service,
	learnService learn.Service,
	notifier noti.Notifier,
	issueProvider snyk.IssueProvider,
	codeScanner *code.Scanner,
	cli cli.Executor,
	ldxSyncService LdxSyncService,
	configResolver types.ConfigResolverInterface,
	scanStateFunc func() scanstates.StateSnapshot,
	remediationProvider remediation.FolderRemediator,
	scanCtx context.Context, //nolint:revive // context.Context as non-first param: stored dependency, not call-scoped
) (types.Command, error) {
	conf := engine.GetConfiguration()
	logger := engine.GetLogger()
	snykApiClient := snyk_api.NewSnykApiClient(conf, logger, engine.GetNetworkAccess().GetHttpClient, configResolver)

	switch commandData.CommandId {
	case types.NavigateToRangeCommand:
		return &navigateToRangeCommand{
			command:            commandData,
			srv:                srv,
			logger:             logger,
			engine:             engine,
			featureFlagService: featureFlagService,
		}, nil
	case types.WorkspaceScanCommand:
		return &workspaceScanCommand{command: commandData, engine: engine, scanCtx: scanCtx}, nil
	case types.WorkspaceFolderScanCommand:
		return &workspaceFolderScanCommand{command: commandData, engine: engine}, nil
	case types.OpenBrowserCommand:
		return &openBrowserCommand{command: commandData, logger: logger}, nil
	case types.LoginCommand:
		return &loginCommand{command: commandData, authService: authService, notifier: notifier, engine: engine, featureFlagService: featureFlagService, ldxSyncService: ldxSyncService, configResolver: configResolver}, nil
	case types.CopyAuthLinkCommand:
		return &copyAuthLinkCommand{command: commandData, authService: authService, notifier: notifier, logger: logger}, nil
	case types.LogoutCommand:
		return &logoutCommand{command: commandData, authService: authService, engine: engine, featureFlagService: featureFlagService}, nil
	case types.TrustWorkspaceFoldersCommand:
		// notifier omitted: trust notifications are sent by ws.TrustFoldersAndScan
		// using the workspace's own notifier — this command needs no separate one.
		return &trustWorkspaceFoldersCommand{command: commandData, engine: engine, configResolver: configResolver, scanCtx: scanCtx}, nil
	case types.GetLearnLesson:
		return &getLearnLesson{command: commandData, srv: srv, learnService: learnService}, nil
	case types.OpenLearnLesson:
		return &openLearnLesson{command: commandData, srv: srv, learnService: learnService}, nil
	case types.GetSettingsSastEnabled:
		return &sastEnabled{command: commandData, logger: logger, authenticationService: authService, engineConfig: conf}, nil
	case types.GetFeatureFlagStatus:
		return &featureFlagStatus{command: commandData, apiClient: snykApiClient, authenticationService: authService, engine: engine}, nil
	case types.GetActiveUserCommand:
		return &getActiveUser{command: commandData, authenticationService: authService, notifier: notifier, engine: engine}, nil
	case types.ReportAnalyticsCommand:
		return &reportAnalyticsCommand{command: commandData, authenticationService: authService, engine: engine, configResolver: configResolver}, nil
	case types.CodeFixCommand:
		return &fixCodeIssue{command: commandData, issueProvider: issueProvider, notifier: notifier, logger: logger, engine: engine}, nil
	case types.CodeFixApplyEditCommand:
		return &applyAiFixEditCommand{
			command:            commandData,
			issueProvider:      issueProvider,
			notifier:           notifier,
			engine:             engine,
			logger:             logger,
			featureFlagService: featureFlagService,
		}, nil
	case types.CodeSubmitFixFeedback:
		return &codeFixFeedback{command: commandData, engine: engine, configResolver: configResolver}, nil
	case types.CodeFixDiffsCommand:
		return &codeFixDiffs{
			command:            commandData,
			codeScanner:        codeScanner,
			srv:                srv,
			issueProvider:      issueProvider,
			notifier:           notifier,
			engine:             engine,
			featureFlagService: featureFlagService,
		}, nil
	case types.ExecuteCLICommand:
		return &executeCLICommand{command: commandData, authService: authService, notifier: notifier, logger: logger, cli: cli, engine: engine, configResolver: configResolver}, nil
	case types.ConnectivityCheckCommand:
		return &connectivityCheckCommand{command: commandData, engine: engine}, nil
	case types.DirectoryDiagnosticsCommand:
		return &directoryDiagnosticsCommand{command: commandData, engine: engine, configResolver: configResolver}, nil
	case types.ClearCacheCommand:
		return &clearCache{command: commandData, engine: engine, scanCtx: scanCtx}, nil
	case types.GenerateIssueDescriptionCommand:
		return &generateIssueDescription{
			command:            commandData,
			issueProvider:      issueProvider,
			featureFlagService: featureFlagService,
			engine:             engine,
			configResolver:     configResolver,
		}, nil
	case types.SubmitIgnoreRequest:
		te, _ := treeEmitterFromContext(ctx)
		return &submitIgnoreRequest{command: commandData, issueProvider: issueProvider, notifier: notifier, srv: srv, engine: engine, configResolver: configResolver, treeEmitter: te, scanStateFunc: scanStateFunc}, nil
	case types.WorkspaceConfigurationCommand:
		return &configurationCommand{command: commandData, srv: srv, logger: logger, engine: engine, configResolver: configResolver}, nil
	case types.GetTreeView:
		return &getTreeViewCommand{command: commandData, engine: engine, scanStateFunc: scanStateFunc}, nil
	case types.ToggleTreeFilter:
		return &toggleTreeFilter{command: commandData, engine: engine, notifier: notifier, configResolver: configResolver}, nil
	case types.SetNodeExpanded:
		return &setNodeExpanded{command: commandData, expandState: treeview.GlobalExpandState()}, nil
	case types.ShowScanErrorDetails:
		return &showScanErrorDetails{command: commandData, srv: srv}, nil
	case types.UpdateFolderConfig:
		return &updateFolderConfig{command: commandData, engine: engine, configResolver: configResolver, scanCtx: scanCtx}, nil
	case types.DismissFeedbackBanner:
		return &dismissFeedbackBanner{command: commandData, engine: engine}, nil
	case types.FeedbackBannerInteracted:
		return &feedbackBannerInteracted{command: commandData, engine: engine}, nil
	case types.RemediationAgentFixFolderCommand:
		return &remediationFixFolderCommand{
			command:   commandData,
			provider:  remediationProvider,
			workspace: config.GetWorkspace(conf),
			logger:    *logger,
		}, nil
	}

	return nil, fmt.Errorf("unknown command %v", commandData)
}
