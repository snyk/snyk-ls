/*
 * © 2022-2026 Snyk Limited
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

// Package code provides Snyk Code (SAST) scanning functionality.
package code

import (
	"context"
	"fmt"
	"sync"

	"github.com/pkg/errors"
	"github.com/puzpuzpuz/xsync"
	"github.com/rs/zerolog"
	codeClient "github.com/snyk/code-client-go"
	codeClientConfig "github.com/snyk/code-client-go/config"
	codeClientHTTP "github.com/snyk/code-client-go/http"
	codeClientObservability "github.com/snyk/code-client-go/observability"
	"github.com/snyk/code-client-go/pkg/code/sast_contract"
	"github.com/snyk/code-client-go/sarif"
	"github.com/snyk/code-client-go/scan"
	"github.com/snyk/go-application-framework/pkg/configuration"
	gafUtils "github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/infrastructure/issuecache"
	"github.com/snyk/snyk-ls/infrastructure/learn"
	"github.com/snyk/snyk-ls/infrastructure/snyk_api"
	"github.com/snyk/snyk-ls/infrastructure/utils"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/folderconfig"
	"github.com/snyk/snyk-ls/internal/notification"
	"github.com/snyk/snyk-ls/internal/observability/performance"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/progress"
	"github.com/snyk/snyk-ls/internal/scannercommon"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
)

type ScanStatus struct {
	// finished channel is closed once the scan has finished
	finished chan bool

	// isRunning is true when the scan is either running or waiting to run, and changed to false when it's done
	isRunning bool

	// isPending is true when the scan is currently waiting for a previous scan to finish
	isPending bool
}

var _ snyk.CacheProvider = (*Scanner)(nil)

func NewScanStatus() *ScanStatus {
	return &ScanStatus{
		finished:  make(chan bool),
		isRunning: false,
		isPending: false,
	}
}

type Scanner struct {
	*issuecache.IssueCache
	SnykApiClient      snyk_api.SnykApiClient
	errorReporter      codeClientObservability.ErrorReporter
	bundleHashesMutex  sync.RWMutex
	changedFilesMutex  sync.RWMutex
	scanStatusMutex    sync.RWMutex
	runningScans       map[types.FilePath]*ScanStatus
	changedPaths       map[types.FilePath]map[types.FilePath]bool // tracks files that were changed since the last scan per workspace folder
	learnService       learn.Service
	featureFlagService featureflag.Service
	fileFilters        *xsync.MapOf[string, *gafUtils.FileFilter]
	notifier           notification.Notifier

	// global map to store last used bundle hashes for each workspace folder
	// these are needed when we want to retrieve auto-fixes for a previously
	// analyzed folder
	bundleHashes      map[types.FilePath]string
	Instrumentor      performance.Instrumentor
	engine            workflow.Engine
	logger            *zerolog.Logger
	codeInstrumentor  codeClientObservability.Instrumentor
	codeErrorReporter codeClientObservability.ErrorReporter
	codeScanner       func(sc *Scanner, folderConfig *types.FolderConfig) (codeClient.CodeScanner, error)
	configResolver    types.ConfigResolverInterface
	progressTracker   *progress.Tracker
}

func (sc *Scanner) BundleHashes() map[types.FilePath]string {
	sc.bundleHashesMutex.RLock()
	defer sc.bundleHashesMutex.RUnlock()
	return sc.bundleHashes
}

func (sc *Scanner) AddBundleHash(key types.FilePath, value string) {
	sc.bundleHashesMutex.Lock()
	defer sc.bundleHashesMutex.Unlock()
	if sc.bundleHashes == nil {
		sc.bundleHashes = make(map[types.FilePath]string)
	}
	sc.bundleHashes[key] = value
}

func New(engine workflow.Engine, instrumentor performance.Instrumentor, apiClient snyk_api.SnykApiClient, reporter codeClientObservability.ErrorReporter, learnService learn.Service, featureFlagService featureflag.Service, notifier notification.Notifier, codeInstrumentor codeClientObservability.Instrumentor, codeErrorReporter codeClientObservability.ErrorReporter, codeScanner func(sc *Scanner, folderConfig *types.FolderConfig) (codeClient.CodeScanner, error), configResolver types.ConfigResolverInterface, progressTracker *progress.Tracker) *Scanner {
	return &Scanner{
		IssueCache:         issuecache.NewIssueCache(product.ProductCode),
		SnykApiClient:      apiClient,
		errorReporter:      reporter,
		runningScans:       map[types.FilePath]*ScanStatus{},
		changedPaths:       map[types.FilePath]map[types.FilePath]bool{},
		fileFilters:        xsync.NewMapOf[*gafUtils.FileFilter](),
		learnService:       learnService,
		featureFlagService: featureFlagService,
		notifier:           notifier,
		bundleHashes:       map[types.FilePath]string{},
		Instrumentor:       instrumentor,
		engine:             engine,
		logger:             engine.GetLogger(),
		codeInstrumentor:   codeInstrumentor,
		codeErrorReporter:  codeErrorReporter,
		codeScanner:        codeScanner,
		configResolver:     configResolver,
		progressTracker:    progressTracker,
	}
}

func (sc *Scanner) getConfigResolver(ctx context.Context) types.ConfigResolverInterface {
	if r, ok := ctx2.ConfigResolverFromContext(ctx); ok && r != nil {
		return r
	}
	return sc.configResolver
}

func (sc *Scanner) IsEnabledForFolder(folderConfig *types.FolderConfig) bool {
	return sc.configResolver.IsProductEnabledForFolder(product.ProductCode, folderConfig)
}

func (sc *Scanner) Product() product.Product {
	return product.ProductCode
}

func (sc *Scanner) SupportedCommands() []types.CommandName {
	return []types.CommandName{types.NavigateToRangeCommand}
}

// Scan implements types.ProductScanner.
// The Code scanner uses bundle-based incremental scanning:
//   - If pathToScan is blank or equals the workspace folder path, a full workspace scan is performed.
//   - Otherwise, pathToScan is treated as a changed file for incremental re-analysis.
func (sc *Scanner) Scan(ctx context.Context, pathToScan types.FilePath) (issues []types.Issue, err error) {
	baseLogger := sc.logger
	workspaceFolderConfig, scanType, workspaceFolder, err := scannercommon.ResolveFolderAndScanType(ctx)
	if err != nil {
		return nil, err
	}
	logger := scannercommon.LoggerWithProductScanFields(baseLogger, "code.Scan", pathToScan, workspaceFolder, scanType)

	logger.Debug().Msg("Code scanner: starting scan")

	//returning nil, when no scan has executed. Will return []types.Issue{} when a scan has executed, but no issues were found.
	if !scannercommon.IsProductEnabledForScan(ctx, sc.getConfigResolver(ctx), product.ProductCode, workspaceFolderConfig) {
		return nil, errors.New(utils.ErrSnykCodeNotEnabledForFolder)
	}

	if err = scannercommon.RequireAuthToken(sc.engine.GetConfiguration(), logger); err != nil {
		return nil, err
	}

	sastResponse := types.GetSastSettings(workspaceFolderConfig.Conf(), workspaceFolder)
	if sastResponse == nil {
		logger.Error().Msg(utils.ErrSastSettingsNotAvailable)
		return nil, errors.New(utils.ErrSastSettingsNotAvailable)
	}

	if !sastResponse.SastEnabled {
		return nil, errors.New(utils.ErrSnykCodeNotEnabled)
	}

	if isLocalEngineEnabled(sastResponse) {
		updateCodeApiLocalEngine(sc.engine, sastResponse)
	}

	// Determine if this is a full workspace scan or incremental file scan
	isFullWorkspaceScan := pathToScan == "" || pathToScan == workspaceFolder

	sc.changedFilesMutex.Lock()
	if sc.changedPaths[workspaceFolder] == nil {
		sc.changedPaths[workspaceFolder] = map[types.FilePath]bool{}
	}
	if isFullWorkspaceScan {
		// For full workspace scans, add the workspace folder itself to signal a scan is needed.
		// getFilesToBeScanned will skip directories but this ensures the changedPaths length check passes.
		sc.changedPaths[workspaceFolder][workspaceFolder] = true
	} else {
		// Track the specific file that changed for incremental scanning
		sc.changedPaths[workspaceFolder][pathToScan] = true
	}
	sc.changedFilesMutex.Unlock()

	// When starting a scan for a workspace folder that's already scanned, the new scan will wait for the previous scan
	// to finish before starting.
	// When there's already a scan waiting, the function returns immediately with empty results.
	scanStatus := NewScanStatus()
	isAlreadyWaiting := sc.waitForScanToFinish(scanStatus, workspaceFolder)
	if isAlreadyWaiting {
		return []types.Issue{}, nil // Returning an empty slice implies that no issues were found
	}
	defer func() {
		sc.scanStatusMutex.Lock()
		scanStatus.isRunning = false
		close(scanStatus.finished)
		sc.scanStatusMutex.Unlock()
	}()

	// Proceed to scan only if there are any changed paths. This ensures the following race condition coverage:
	// It could be that one of throttled scans updated the changedPaths set, but the initial scan has picked up it's updated and proceeded with a scan in the meantime.
	sc.changedFilesMutex.Lock()
	if len(sc.changedPaths[workspaceFolder]) <= 0 {
		sc.changedFilesMutex.Unlock()
		return []types.Issue{}, nil
	}

	filesToBeScanned := sc.getFilesToBeScanned(workspaceFolder)
	sc.changedFilesMutex.Unlock()

	results, err := internalScan(ctx, sc, workspaceFolder, logger, filesToBeScanned)
	if err != nil {
		return nil, err
	}

	// Populate HTML template
	sc.enhanceIssuesDetails(results)

	sc.RemoveFromCache(filesToBeScanned)
	sc.AddToCache(results)
	return results, err
}

func internalScan(ctx context.Context, sc *Scanner, folderPath types.FilePath, logger zerolog.Logger, filesToBeScanned map[types.FilePath]bool) (results []types.Issue, err error) {
	folderConfig, _ := ctx2.FolderConfigFromContext(ctx)

	span := sc.Instrumentor.StartSpan(ctx, "code.ScanWorkspace")
	defer sc.Instrumentor.Finish(span)
	ctx, cancel := context.WithCancel(span.Context())
	defer cancel()

	logger.Debug().
		Int("fileCount", len(filesToBeScanned)).
		Msg("Code scanner: files to be scanned")

	t := sc.progressTracker.NewScan(true, folderPath)
	go func() { t.CancelOrDone(cancel, ctx.Done()) }()

	t.BeginWithMessage(string("Snyk Code: scanning "+folderPath), "starting scan")
	defer t.EndWithMessage(string("Snyk Code: scan of " + folderPath + " done"))

	files, err := sc.filteredFiles(folderConfig, logger)
	if err != nil {
		return nil, err
	}

	if ctx.Err() != nil {
		return []types.Issue{}, nil
	}

	codeConsistentIgnoresEnabled := folderConfig.GetFeatureFlag(featureflag.SnykCodeConsistentIgnores)
	results, err = sc.UploadAndAnalyze(ctx, folderPath, folderConfig, files, filesToBeScanned, codeConsistentIgnoresEnabled, t)

	return results, err
}

// lsDefaultIgnoredRules keeps version control internals and OS metadata out of every scan.
var lsDefaultIgnoredRules = []string{"**/.git/**", "**/.svn/**", "**/.hg/**", "**/.bzr/**", "**/.DS_Store/**"} //nolint:gochecknoglobals // a fixed rule set Go cannot express as a const

// filteredFiles picks the file filtering implementation for the folder being scanned based on a FF:
// newFilteredFiles when it is set for the folder's organization, legacyFilteredFiles when it is not.
func (sc *Scanner) filteredFiles(folderConfig *types.FolderConfig, logger zerolog.Logger) (chan string, error) {
	if folderConfig == nil {
		// Refused rather than defaulted: a missing folder config reads every flag as off, which would
		// quietly filter the folder as though the rollout had never reached it.
		return nil, errors.New("cannot filter files without a folder config")
	}

	if folderConfig.GetFeatureFlag(gafUtils.FF_GITIGNORE_RESPECT_TRACKED_FILES) {
		return sc.newFilteredFiles(folderConfig, logger)
	}

	return sc.legacyFilteredFiles(folderConfig.FolderPath, logger)
}

// newFilteredFiles is the new CLI-1721 file filtering, for those with the tracked files rollout flag.
// It copies GAF's InvocationContext.GetFileFilter and code-client-go's getFilesForPath as closely as
// it can, because the language server does not run the workflow that would otherwise provide them:
// https://github.com/snyk/go-application-framework/blob/b378283eb7c3f05ff3a9b2a959112e0188e29477/pkg/workflow/invocationcontextimpl.go#L117-L124
// https://github.com/snyk/code-client-go/blob/e316c23ced051fc67a6a6aa6f48b8ce726309169/internal/commands/code_workflow/native_workflow.go#L396-L409
//
// TODO(IDE-2475): delete this once the Snyk Code scanner runs the code-client-go workflow, which does
// this filtering itself.
func (sc *Scanner) newFilteredFiles(folderConfig *types.FolderConfig, logger zerolog.Logger) (chan string, error) {
	// The organization is set so that anything the file filter resolves from this configuration answers
	// for the folder being scanned rather than the global organization. The two flag values are then set
	// explicitly because they are already known: an explicit value short-circuits GAF's resolver, which
	// would otherwise re-fetch them over the network on every scan.
	folderConf := folderConfig.Conf()
	if folderConf == nil {
		folderConf = sc.engine.GetConfiguration()
	}

	conf := sc.engine.GetConfiguration().Clone()
	conf.Set(configuration.ORGANIZATION,
		config.FolderOrganizationFromConfig(folderConf, folderConfig.FolderPath, &logger))
	conf.Set(gafUtils.FF_GITIGNORE_RESPECT_TRACKED_FILES, true)
	conf.Set(gafUtils.FF_FILE_FILTER_METACHARACTER_FIX,
		folderConfig.GetFeatureFlag(gafUtils.FF_FILE_FILTER_METACHARACTER_FIX))

	fileFilter := gafUtils.NewFileFilter(string(folderConfig.FolderPath), &logger,
		gafUtils.WithConfig(conf),
		gafUtils.WithMetrics(sc.engine.GetAnalytics()),
		gafUtils.WithThreadNumber(conf.GetInt(configuration.MAX_THREADS)),
	)

	// Spelled out rather than shared with legacyFilteredFiles so this stays a line-for-line mirror of
	// the code-client-go function above, which is what makes a future diff against that source honest.
	rules, err := fileFilter.GetRules(getExclusionRuleFiles(types.GetSastSettings(folderConf, folderConfig.FolderPath)))
	if err != nil {
		return nil, err
	}

	return fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), append(lsDefaultIgnoredRules, rules...)), nil
}

// getExclusionRuleFiles returns the filenames that the file filter parses exclusion rules from.
// Rules from .dcignore and .snyk (exclude.code / exclude.global) are loaded unless the
// organization disables file exclusions. A nil response or unset field keeps the default,
// which loads both.
func getExclusionRuleFiles(sastResponse *sast_contract.SastResponse) []string {
	ruleFiles := []string{".gitignore"}
	if sastResponse.IsDotSnykFileExcludesEnabled() {
		ruleFiles = append(ruleFiles, ".dcignore", ".snyk")
	}
	return ruleFiles
}

// legacyFilteredFiles is the pre-CLI-1721 file filtering, for those without the GitIgnoreRespectTrackedFiles FF.
func (sc *Scanner) legacyFilteredFiles(folderPath types.FilePath, logger zerolog.Logger) (chan string, error) {
	fileFilter, _ := sc.fileFilters.Load(string(folderPath))
	if fileFilter == nil {
		fileFilter = gafUtils.NewFileFilter(string(folderPath), &logger)
		sc.fileFilters.Store(string(folderPath), fileFilter)
	}

	// Locked: this is the control arm of a live rollout, so changing which rule files it reads would
	// need a feature flag and a rollout of its own.
	rules, err := fileFilter.GetRules([]string{".gitignore", ".dcignore", ".snyk"})
	if err != nil {
		return nil, err
	}

	return fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), append(lsDefaultIgnoredRules, rules...)), nil
}

// Populate HTML template
func (sc *Scanner) enhanceIssuesDetails(issues []types.Issue) {
	logger := sc.engine.GetLogger().With().Str("method", "issue_enhancer.enhanceIssuesDetails").Logger()

	for i := range issues {
		issue := issues[i]
		issueData, ok := issue.GetAdditionalData().(snyk.CodeIssueData)
		if !ok {
			logger.Error().Msg("Failed to fetch additional data")
			continue
		}

		lesson, err := sc.learnService.GetLesson(issue.GetEcosystem(), issue.GetID(), issue.GetCWEs(), issue.GetCVEs(), issue.GetIssueType())
		if err != nil {
			logger.Warn().Err(err).Msg("Failed to get lesson")
			sc.errorReporter.CaptureError(err, codeClientObservability.ErrorReporterOptions{ErrorDiagnosticPath: ""})
		} else if lesson != nil && lesson.Url != "" {
			issue.SetLessonUrl(lesson.Url)
		}
		issue.SetAdditionalData(issueData)
	}
}

// getFilesToBeScanned returns a map of files that need to be scanned and removes them from the changedPaths set.
// This function also analyzes interfile dependencies, taking into account the dataflow between files.
func (sc *Scanner) getFilesToBeScanned(folderPath types.FilePath) map[types.FilePath]bool {
	logger := sc.engine.GetLogger().With().Str("method", "code.getFilesToBeScanned").Logger()
	changedFiles := make(map[types.FilePath]bool)
	for changedPath := range sc.changedPaths[folderPath] {
		if uri.IsDirectory(changedPath) {
			logger.Debug().Any("path", changedPath).Msg("skipping directory")
			continue
		}
		changedFiles[changedPath] = true
		delete(sc.changedPaths[folderPath], changedPath)
		logger.Debug().Any("path", changedPath).Msg("added to changed files")

		// determine interfile dependencies
		cache := sc.Cache.GetAll()
		for filePath, fileIssues := range cache {
			referencedFiles := getReferencedFiles(fileIssues)
			for _, referencedFile := range referencedFiles {
				if referencedFile == changedPath {
					changedFiles[filePath] = true
					logger.Debug().Any("path", filePath).Any("referencedFile", referencedFile).Msg("added to changed files")
				}
			}
		}
	}
	return changedFiles
}

func getReferencedFiles(issues []types.Issue) []types.FilePath {
	var referencedFiles []types.FilePath
	for _, issue := range issues {
		if issue.GetAdditionalData() == nil {
			continue
		}
		codeIssueData, ok := issue.GetAdditionalData().(snyk.CodeIssueData)
		if !ok {
			continue
		}
		for _, dataFlow := range codeIssueData.DataFlow {
			referencedFiles = append(referencedFiles, dataFlow.FilePath)
		}
	}
	return referencedFiles
}

func (sc *Scanner) waitForScanToFinish(scanStatus *ScanStatus, folderPath types.FilePath) bool {
	waitForPreviousScan := false
	scanStatus.isRunning = true
	sc.scanStatusMutex.Lock()
	previousScanStatus, wasFound := sc.runningScans[folderPath]
	if wasFound && previousScanStatus.isRunning {
		if previousScanStatus.isPending {
			sc.scanStatusMutex.Unlock()
			return true
		}

		waitForPreviousScan = true
		scanStatus.isPending = true
	}

	sc.runningScans[folderPath] = scanStatus
	sc.scanStatusMutex.Unlock()
	if waitForPreviousScan {
		<-previousScanStatus.finished // Block here until previous scan is finished

		// Setting isPending = false allows for future scans to wait for the current
		// scan to finish, instead of returning immediately
		sc.scanStatusMutex.Lock()
		scanStatus.isPending = false
		sc.scanStatusMutex.Unlock()
	}
	return false
}

func (sc *Scanner) UploadAndAnalyze(ctx context.Context, path types.FilePath, folderConfig *types.FolderConfig, files <-chan string, changedFiles map[types.FilePath]bool, codeConsistentIgnores bool, t *progress.Task) (issues []types.Issue, err error) {
	method := "code.UploadAndAnalyze"
	logger := sc.engine.GetLogger().With().Str("method", method).Logger()

	if ctx.Err() != nil {
		logger.Info().Msg("Code scanner received cancellation signal")
		return issues, nil
	}
	span := sc.Instrumentor.StartSpan(ctx, method)
	defer sc.Instrumentor.Finish(span)

	requestId := span.GetTraceId() // use span trace id as code-request-id
	logger.Info().Str("requestId", requestId).Msg("Starting Code analysis.")

	var target scan.Target
	if remoteRepoUrl := folderconfig.RemoteRepoUrlOverride(sc.getConfigResolver(ctx), folderConfig); remoteRepoUrl != "" {
		target, err = scan.NewRepositoryTarget(string(path), scan.WithRepositoryUrl(remoteRepoUrl))
	} else {
		target, err = scan.NewRepositoryTarget(string(path))
	}
	if err != nil {
		logger.Warn().Err(err).Msg("could not determine repository URL (target)")
	}

	// convert changedFiles to map[string]bool
	stringChangedFiles := make(map[string]bool)
	for k, v := range changedFiles {
		stringChangedFiles[string(k)] = v
	}

	// Create a new code scanner with Organization populated from folder configuration
	newCodeScanner, err := sc.codeScanner(sc, folderConfig)
	if err != nil {
		return []types.Issue{}, fmt.Errorf("failed to create code scanner: %w", err)
	}

	var sarifResponse *sarif.SarifResponse
	var bundleHash string
	if codeConsistentIgnores {
		sarifResponse, bundleHash, err = newCodeScanner.UploadAndAnalyze(ctx, requestId, target, files, stringChangedFiles)
	} else {
		shardKey := getShardKey(path, config.GetToken(sc.engine.GetConfiguration()))

		// We listen for updates from the codeScanner on a channel. The codeScanner will close the channel
		statusChannel := make(chan scan.LegacyScanStatus)

		go func() {
			for status := range statusChannel {
				t.ReportWithMessage(status.Percentage, status.Message)
			}
		}()

		sarifResponse, bundleHash, err = newCodeScanner.UploadAndAnalyzeLegacy(ctx, requestId, target, shardKey, files, stringChangedFiles, statusChannel)
	}

	if err != nil || ctx.Err() != nil {
		return []types.Issue{}, err
	}

	if sarifResponse == nil {
		logger.Info().Str("requestId", requestId).Msg("Sarif is nil")
		return []types.Issue{}, nil
	} else {
		logger.Debug().
			Str("method", method).
			Str("status", sarifResponse.Status).
			Float64("progress", sarifResponse.Progress).
			Int("fetchingCodeTime", sarifResponse.Timing.FetchingCode).
			Int("analysisTime", sarifResponse.Timing.Analysis).
			Int("filesAnalyzed", len(sarifResponse.Coverage)).
			Msg("Received response summary")
	}

	sc.bundleHashesMutex.Lock()
	sc.bundleHashes[path] = bundleHash
	sc.bundleHashesMutex.Unlock()

	converter := SarifConverter{sarif: *sarifResponse, logger: &logger, hoverVerbosity: types.GetGlobalInt(sc.engine.GetConfiguration(), types.SettingHoverVerbosity), engine: sc.engine}
	issues, err = converter.toIssues(path)
	if err != nil {
		return []types.Issue{}, err
	}
	issueEnhancer := newIssueEnhancer(
		sc.Instrumentor,
		sc.errorReporter,
		sc.notifier,
		sc.learnService,
		requestId,
		path,
		sc.engine,
		folderConfig,
		sc.configResolver,
	)
	issueEnhancer.addIssueActions(ctx, issues)

	return issues, nil
}

// createCodeConfig creates a new codeConfig with Organization populated from folder configuration
// and delegates other values to the language server config
func (sc *Scanner) createCodeConfig(workspaceFolderConfig *types.FolderConfig) (codeClientConfig.Config, error) {
	logger := sc.engine.GetLogger().With().Str("method", "code.createCodeConfig").Logger()

	if workspaceFolderConfig == nil {
		return nil, fmt.Errorf("folder config is required to create code config")
	}

	workspaceFolderPath := workspaceFolderConfig.FolderPath
	fConf := workspaceFolderConfig.Conf()
	if fConf == nil {
		fConf = sc.engine.GetConfiguration()
	}
	organization := config.FolderOrganizationFromConfig(fConf, workspaceFolderConfig.FolderPath, sc.engine.GetLogger())
	if organization == "" {
		return nil, fmt.Errorf("no organization found for workspace folder %s", workspaceFolderPath)
	}

	orgUUID, err := config.ResolveOrgToUUIDWithEngine(sc.engine, organization)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve organization to UUID for workspace folder %s: %w", workspaceFolderPath, err)
	}

	codeApiURL, err := getCodeApiUrlFromFolderConfig(sc.engine, workspaceFolderConfig)
	if err != nil {
		msg := fmt.Sprintf("Failed to get code api url for workspace folder %s", workspaceFolderPath)
		logger.Error().Msg(msg)
		return nil, err
	}

	// Create a lazy config that delegates to the language server config
	return &CodeConfig{
		orgForFolder:   orgUUID,
		engine:         sc.engine,
		codeApiUrl:     codeApiURL,
		configResolver: sc.configResolver,
	}, nil
}

// CreateCodeScanner creates a real code scanner with Organization populated from folder configuration
func CreateCodeScanner(scanner *Scanner, folderConfig *types.FolderConfig) (codeClient.CodeScanner, error) {
	// Create a new codeConfig with Organization populated from workspace folder configuration
	codeConfig, err := scanner.createCodeConfig(folderConfig)
	if err != nil {
		return nil, err
	}

	// Create a new HTTP client
	httpClient := codeClientHTTP.NewHTTPClient(
		scanner.engine.GetNetworkAccess().GetHttpClient,
		codeClientHTTP.WithLogger(scanner.engine.GetLogger()),
		codeClientHTTP.WithInstrumentor(scanner.codeInstrumentor),
		codeClientHTTP.WithErrorReporter(scanner.codeErrorReporter),
	)

	// Create and return a new code scanner with the custom config
	return codeClient.NewCodeScanner(
		codeConfig,
		httpClient,
		codeClient.WithTrackerFactory(NewCodeTrackerFactory(scanner.progressTracker)),
		codeClient.WithLogger(scanner.engine.GetLogger()),
		codeClient.WithInstrumentor(scanner.codeInstrumentor),
		codeClient.WithErrorReporter(scanner.codeErrorReporter),
	), nil
}
