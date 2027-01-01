package server

import (
	"context"
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creachadair/jrpc2/server"
	"github.com/cucumber/godog"
	sglsp "github.com/sourcegraph/go-lsp"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/code-client-go/pkg/code/sast_contract"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/local_workflows/ignore_workflow"
	gafUtils "github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/application/di"
	"github.com/snyk/snyk-ls/domain/ide/command"
	"github.com/snyk/snyk-ls/domain/ide/workspace"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/domain/snyk/persistence"
	"github.com/snyk/snyk-ls/domain/snyk/remediation"
	"github.com/snyk/snyk-ls/domain/snyk/scanner"
	"github.com/snyk/snyk-ls/infrastructure/authentication"
	"github.com/snyk/snyk-ls/infrastructure/code"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/infrastructure/snyk_api"
	"github.com/snyk/snyk-ls/infrastructure/utils"
	"github.com/snyk/snyk-ls/internal/folderconfig"
	"github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/observability/performance"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
)

// bddSteps is the step registry for every .feature file, created fresh per
// scenario so no state leaks across scenarios. Steps drive the real language
// server through the existing test harness rather than a new one; step
// bodies reach scenarioT only via runOnScenarioGoroutine (see below).
type bddSteps struct {
	t *testing.T // suite-level T, used only to spawn per-scenario subtests

	scenarioT    *testing.T
	scenarioDone chan struct{}
	scenarioDied chan struct{}
	stepFunc     chan func() error
	stepResult   chan error

	engine              workflow.Engine
	loc                 server.Local
	jsonRPCRecorder     *testsupport.JsonRPCRecorder
	deps                di.Dependencies
	scanPersister       persistence.ScanSnapshotPersister
	scanStateAggregator scanstates.Aggregator

	initResult  types.InitializeResult
	initialized bool
	dialogHTML  string
	folderPath  types.FilePath

	deltaFileDir     types.FilePath
	deltaFilePath    types.FilePath
	deltaOssFilePath types.FilePath
	lastDiagnostics  []types.Diagnostic
	lastTreeViewHTML string

	savedLlmProvider    string
	savedLlmModel       string
	savedLlmBaseUrl     string
	fixCapturedProvider string
	fixCapturedModel    string
	fixCapturedIssueIDs string
	fixRan              bool
	fixCommandErr       error

	ignoreCapturedRemoteRepoUrl string
	ignoreCapturedFindingId     string
	scannedFindingId            string
	scannedIssueID              string
	ignoreCommandErr            error

	issueDetailsHtml string
	issueDetailsErr  error

	excludeFolderPath          types.FilePath
	dotSnykFileExcludesEnabled bool
	capturedCodeScanRelFileSet map[string]bool
}

func newBDDSteps(t *testing.T) *bddSteps {
	t.Helper()
	return &bddSteps{t: t}
}

func (s *bddSteps) register(sc *godog.ScenarioContext) {
	sc.Before(s.beforeScenario)
	sc.After(s.afterScenario)
	sc.Given(`^a running language server$`, func() error {
		return s.runOnScenarioGoroutine(s.aRunningLanguageServer)
	})
	// Step, not When: this step is reused as "And" (inheriting Given) in the
	// delta-fail-open scenarios, and Given/When/Then in godog match only their
	// own keyword - "And"/"But" copy the preceding step's keyword.
	sc.Step(`^the editor sends the initialize request$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theEditorSendsTheInitializeRequest(ctx) })
	})
	sc.Then(`^the server responds with its capabilities$`, func() error {
		return s.runOnScenarioGoroutine(s.theServerRespondsWithItsCapabilities)
	})
	sc.Given(`^delta findings are switched to "New new issues" globally$`, func() error {
		return s.runOnScenarioGoroutine(s.deltaFindingsAreEnabled)
	})
	sc.Given(`^delta findings are switched to "New new issues" at the workspace folder level$`, func() error {
		return s.runOnScenarioGoroutine(s.deltaFindingsAreEnabled)
	})
	// Step, not Given: used as "When" in one scenario and "And" (inheriting
	// Given) in others - see the keyword note above.
	sc.Step(`^(?:the developer has saved|the developer saves) a file with a security issue for the first time$`, func() error {
		return s.runOnScenarioGoroutine(s.developerSavesFileWithSecurityIssue)
	})
	sc.Then(`^the editor is notified of the security issue$`, func() error {
		return s.runOnScenarioGoroutine(s.editorIsNotifiedOfTheSecurityIssue)
	})
	sc.Given(`^the developer has a Code issue found by Snyk$`, func() error {
		return s.runOnScenarioGoroutine(s.developerHasACodeIssueFoundBySnyk)
	})
	sc.When(`^the developer asks Snyk to fix the issue with AI$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperAsksSnykToFixTheIssueWithAi(ctx) })
	})
	sc.Then(`^the editor receives a structured AI fix result for the issue$`, func() error {
		return s.runOnScenarioGoroutine(s.theEditorReceivesAStructuredAiFixResultForTheIssue)
	})
	sc.When(`^the editor asks for diagnostics for the whole workspace$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.editorAsksForWorkspaceDiagnostics(ctx) })
	})
	sc.When(`^the editor asks for diagnostics for that file$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.editorAsksForFileDiagnostics(ctx) })
	})
	sc.Then(`^the editor is told about the security issue$`, func() error {
		return s.runOnScenarioGoroutine(s.editorIsToldAboutTheSecurityIssue)
	})
	sc.When(`^the editor asks for the issue tree view$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.editorAsksForTheIssueTreeView(ctx) })
	})
	sc.Then(`^the issue tree view shows the security issue$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.issueTreeViewShowsTheSecurityIssue(ctx) })
	})
	sc.Given(`^the workspace folder's organization "([^"]*)" was (auto-selected|chosen in settings)$`, func(org, source string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theWorkspaceFoldersOrganizationWas(org, source) })
	})
	sc.Given(`^the global organization "([^"]*)" was chosen in settings$`, func(org string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theGlobalOrganizationWasChosenInSettings(org) })
	})
	sc.Given(`^the account default organization is "([^"]*)"$`, func(org string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theAccountDefaultOrganizationIs(org) })
	})
	sc.Given(`^the workspace folder has no folder-specific organization$`, func() error {
		return s.runOnScenarioGoroutine(s.theWorkspaceFolderHasNoFolderSpecificOrganization)
	})
	sc.Given(`^the workspace folder has auto-selection turned off without a folder organization$`, func() error {
		return s.runOnScenarioGoroutine(s.theWorkspaceFolderHasAutoSelectionTurnedOffWithoutAFolderOrganization)
	})
	sc.Given(`^Snyk Code is not enabled for that organization$`, func() error {
		return s.runOnScenarioGoroutine(s.snykCodeIsNotEnabledForThatOrganization)
	})
	sc.Then(`^the Code node tooltip starts with "([^"]*)"$`, func(tooltip string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theCodeNodeTooltipStartsWith(tooltip) })
	})
	sc.Given(`^the developer has an established baseline (?:with|for one product with) one known issue$`, func() error {
		return s.runOnScenarioGoroutine(s.developerHasEstablishedBaseline)
	})
	sc.Given(`^the developer has an established baseline for "([^"]*)" with one known issue$`, func(product string) error {
		return s.runOnScenarioGoroutine(func() error { return s.developerHasEstablishedBaselineForProduct(product) })
	})
	// Step: "When" in delta-fail-open, "And" after a Given in remy-delta-scoping.
	sc.Step(`^the developer saves a file that introduces a new issue alongside the known one$`, func() error {
		return s.runOnScenarioGoroutine(s.developerSavesFileWithNewIssueAlongsideKnown)
	})
	sc.Then(`^the editor is notified of only the newly introduced issue$`, func() error {
		return s.runOnScenarioGoroutine(s.editorNotifiedOfOnlyNewIssue)
	})
	sc.When(`^the developer saves a file that produces a new "([^"]*)" issue and an "([^"]*)" issue$`, func(product1, product2 string) error {
		return s.runOnScenarioGoroutine(func() error { return s.developerSavesFileWithProductIssues(product1, product2) })
	})
	sc.Then(`^the editor is notified of both the newly introduced "([^"]*)" issue and the "([^"]*)" issue$`, func(product1, product2 string) error {
		return s.runOnScenarioGoroutine(func() error { return s.editorNotifiedOfBothProductIssues(product1, product2) })
	})
	sc.Given(`^a workspace folder is open$`, func() error {
		return s.runOnScenarioGoroutine(s.aWorkspaceFolderIsOpen)
	})
	sc.Then(`^the folder has no Ambient Canary autonomy override$`, func() error {
		return s.runOnScenarioGoroutine(s.theFolderHasNoAmbientCanaryAutonomyOverride)
	})
	sc.When(`^the editor sets the folder's Ambient Canary autonomy to "([^"]*)"$`, func(ctx context.Context, autonomy string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theEditorSetsTheFoldersAmbientCanaryAutonomyTo(ctx, autonomy) })
	})
	sc.Then(`^the folder's effective Ambient Canary autonomy is "([^"]*)"$`, func(autonomy string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theFoldersEffectiveAmbientCanaryAutonomyIs(autonomy) })
	})
	sc.When(`^a developer saves "([^"]*)" as the LLM provider with custom API endpoint "([^"]*)"$`, func(ctx context.Context, provider, endpoint string) error {
		return s.runOnScenarioGoroutine(func() error { return s.aDeveloperSavesTheLlmProviderAndEndpoint(ctx, provider, endpoint) })
	})
	sc.When(`^a developer saves "([^"]*)" as the LLM provider with model "([^"]*)"$`, func(ctx context.Context, provider, model string) error {
		return s.runOnScenarioGoroutine(func() error { return s.aDeveloperSavesTheLlmProviderAndModel(ctx, provider, model) })
	})
	sc.When(`^the developer reopens the Snyk configuration dialog$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperReopensTheConfigurationDialog(ctx) })
	})
	sc.When(`^a developer reopens the Snyk configuration dialog$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperReopensTheConfigurationDialog(ctx) })
	})
	sc.When(`^a developer reopens the Snyk configuration dialog without ever choosing an LLM provider$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperReopensTheConfigurationDialog(ctx) })
	})
	sc.Then(`^the configuration dialog does not render Ambient Canary or LLM settings$`, func() error {
		return s.runOnScenarioGoroutine(s.theDialogDoesNotRenderAmbientCanaryOrLlmSettings)
	})
	sc.Then(`^the language server has persisted the chosen LLM provider and (model|endpoint)$`, func(field string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theLanguageServerHasPersistedTheChosenLlmProviderAnd(field) })
	})
	sc.Then(`^the language server has no persisted LLM provider$`, func() error {
		return s.runOnScenarioGoroutine(s.theLanguageServerHasNoPersistedLlmProvider)
	})
	sc.Then(`^the configuration dialog contains no field for an LLM API key$`, func() error {
		return s.runOnScenarioGoroutine(s.theDialogContainsNoLlmApiKeyField)
	})
	sc.When(`^the developer asks Snyk to autonomously fix a folder$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperAsksSnykToFixAFolder(ctx) })
	})
	sc.Then(`^the fix runs with the developer's chosen LLM provider and model$`, func() error {
		return s.runOnScenarioGoroutine(s.theFixRunsWithTheChosenProviderAndModel)
	})
	sc.Given(`^a folder that is not a Git repository$`, func() error {
		return s.runOnScenarioGoroutine(s.aFolderThatIsNotAGitRepository)
	})
	sc.Given(`^a folder that is a Git repository with a remote$`, func() error {
		return s.runOnScenarioGoroutine(s.aFolderThatIsAGitRepositoryWithARemote)
	})
	sc.Step(`^the developer sets "([^"]*)" as a global additional parameter$`, func(ctx context.Context, param string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperSetsAGlobalAdditionalParameter(ctx, param) })
	})
	sc.Given(`^the developer sets "([^"]*)" as the folder's additional parameter$`, func(ctx context.Context, param string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperSetsTheFoldersAdditionalParameter(ctx, param) })
	})
	sc.When(`^the developer saves a file with a security issue$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperSavesAFileWithASecurityIssue(ctx) })
	})
	sc.When(`^the developer creates an ignore for that issue$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperCreatesAnIgnoreForThatIssue(ctx) })
	})
	sc.Then(`^the ignore is filed for repository "([^"]*)"$`, func(repoUrl string) error {
		return s.runOnScenarioGoroutine(func() error { return s.theIgnoreIsFiledForRepository(repoUrl) })
	})
	sc.Then(`^the ignore is filed against the finding the scan produced$`, func() error {
		return s.runOnScenarioGoroutine(s.theIgnoreIsFiledAgainstTheFindingTheScanProduced)
	})
	sc.Then(`^the issue shows as ignored$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theIssueShowsAsIgnored(ctx) })
	})
	sc.Then(`^no error notification is shown to the developer$`, func() error {
		return s.runOnScenarioGoroutine(s.noErrorNotificationIsShownToTheDeveloper)
	})
	sc.Then(`^the issue details offer an enabled "Create ignore" button$`, func() error {
		return s.runOnScenarioGoroutine(s.theIssueDetailsOfferAnEnabledCreateIgnoreButton)
	})
	sc.When(`^the developer opens the issue details$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperOpensTheIssueDetails(ctx) })
	})
	sc.Then(`^the issue details offer a disabled "Create ignore" button with an explanation to add a Git remote or set --remote-repo-url, then rescan$`, func() error {
		return s.runOnScenarioGoroutine(s.theIssueDetailsOfferADisabledCreateIgnoreButtonWithExplanation)
	})
	sc.Given(`^the developer saves a file that still has only the known issue$`, func() error {
		return s.runOnScenarioGoroutine(s.developerSavesFileWithOnlyKnownIssue)
	})
	sc.When(`^the developer asks Snyk to autonomously fix that workspace folder$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.theDeveloperAsksSnykToFixTheWorkspaceFolder(ctx) })
	})
	sc.Then(`^the fix runs scoped to only the newly introduced finding$`, func() error {
		return s.runOnScenarioGoroutine(func() error { return s.theFixRunsScopedTo(newIssueFindingID) })
	})
	sc.Then(`^the fix runs on the whole folder$`, func() error {
		return s.runOnScenarioGoroutine(func() error { return s.theFixRunsScopedTo("") })
	})
	sc.Then(`^the fix does not run$`, func() error {
		return s.runOnScenarioGoroutine(s.theFixDoesNotRun)
	})
	sc.Given(`^a workspace folder with \.snyk, \.dcignore, and \.gitignore exclusion rules$`, func() error {
		return s.runOnScenarioGoroutine(s.aWorkspaceFolderWithExclusionRules)
	})
	sc.Given(`^the organization disables local file exclusions for the folder$`, func() error {
		return s.runOnScenarioGoroutine(func() error { return s.setOrgLocalFileExcludes(false) })
	})
	sc.Given(`^the organization enables local file exclusions for the folder$`, func() error {
		return s.runOnScenarioGoroutine(func() error { return s.setOrgLocalFileExcludes(true) })
	})
	sc.When(`^a Snyk Code scan runs on the folder$`, func(ctx context.Context) error {
		return s.runOnScenarioGoroutine(func() error { return s.aSnykCodeScanRunsOnTheFolder(ctx) })
	})
	sc.Then(`^the scan includes files matched by \.snyk and \.dcignore$`, func() error {
		return s.runOnScenarioGoroutine(s.theScanIncludesDotSnykAndDcignoreFiles)
	})
	sc.Then(`^the scan still excludes files matched by \.gitignore$`, func() error {
		return s.runOnScenarioGoroutine(s.theScanExcludesGitignoreFiles)
	})
	sc.Then(`^the scan excludes files matched by \.snyk, \.dcignore, and \.gitignore$`, func() error {
		return s.runOnScenarioGoroutine(s.theScanExcludesAllRuleMatchedFiles)
	})
}

// beforeScenario runs the scenario as a subtest of the suite-level T so
// t.Cleanup (e.g. setupServer's) fires per scenario, not once at TestBDD's end.
func (s *bddSteps) beforeScenario(ctx context.Context, sc *godog.Scenario) (context.Context, error) {
	ready := make(chan struct{})
	s.scenarioDone = make(chan struct{})
	s.scenarioDied = make(chan struct{})
	s.stepFunc = make(chan func() error)
	s.stepResult = make(chan error)

	go func() {
		defer close(s.scenarioDied)
		s.t.Run(sc.Name, func(subT *testing.T) {
			s.scenarioT = subT
			close(ready)
			for {
				select {
				case fn := <-s.stepFunc:
					s.runStep(fn)
				case <-s.scenarioDone:
					return
				}
			}
		})
	}()
	<-ready
	return ctx, nil
}

func (s *bddSteps) afterScenario(ctx context.Context, sc *godog.Scenario, err error) (context.Context, error) {
	close(s.scenarioDone)
	<-s.scenarioDied
	return ctx, err
}

// runStep sends exactly one result on every exit path - return, panic, or a
// scenarioT.Fatal/FailNow Goexit - and calls scenarioT.Fail() on error or
// panic so the per-scenario subtest reflects the failure instead of reporting
// a false PASS.
func (s *bddSteps) runStep(fn func() error) {
	reported := false
	defer func() {
		if r := recover(); r != nil {
			if s.scenarioT != nil {
				s.scenarioT.Fail()
			}
			s.stepResult <- fmt.Errorf("step panicked: %v\n%s", r, debug.Stack())
			return
		}
		if !reported {
			s.stepResult <- fmt.Errorf("step aborted: scenario T.Fatal/FailNow was called")
		}
	}()
	err := fn()
	reported = true
	if err != nil && s.scenarioT != nil {
		s.scenarioT.Fail()
	}
	s.stepResult <- err
}

// runOnScenarioGoroutine hands fn to the scenario's own goroutine and blocks
// for its result. Step definitions must go through this instead of running
// directly on godog's goroutine: helpers like testutil.UnitTestWithEngine and
// setupServer take scenarioT and may call t.Fatal/FailNow, whose
// runtime.Goexit only unwinds the calling goroutine - calling it from
// godog's goroutine would hang the scenario instead of failing it.
func (s *bddSteps) runOnScenarioGoroutine(fn func() error) error {
	select {
	case s.stepFunc <- fn:
	case <-s.scenarioDied:
		return errors.New("scenario goroutine died before it could receive the step")
	}

	select {
	case err := <-s.stepResult:
		return err
	case <-s.scenarioDied:
		return errors.New("scenario goroutine died before it could report the step's result")
	}
}

func (s *bddSteps) aRunningLanguageServer() error {
	engine, tokenService := testutil.UnitTestWithEngine(s.scenarioT)
	// A real GitPersistenceProvider (rather than the NopScanPersister default) so
	// baseline-availability scenarios can exercise ErrBaselineDoesntExist and Add()
	// for real, instead of the no-op persister's trivial always-succeeds behavior.
	s.scanPersister = persistence.NewGitPersistenceProvider(engine.GetLogger(), engine.GetConfiguration())

	// di.TestInit defaults to a NoopStateAggregator, so the real scan pipeline's
	// SetScanInProgress/SetScanDone calls (which gate tree-view rendering) go
	// nowhere. Build a real one - wired with a NoopEmitter so it tracks state
	// without pushing extra notifications the other scenarios don't expect.
	resolver, err := s.newConfigResolver(engine)
	if err != nil {
		return err
	}
	realScanStateAggregator := scanstates.NewScanStateAggregator(engine.GetConfiguration(), engine.GetLogger(), &scanstates.NoopEmitter{}, resolver, engine)

	baseDeps := di.TestInit(s.scenarioT, engine, tokenService, &di.Dependencies{
		ScanPersister:       s.scanPersister,
		ConfigResolver:      resolver,
		ScanStateAggregator: realScanStateAggregator,
	})

	// di.TestInit unconditionally installs a CommandServiceMock, which returns
	// (nil, nil) for every command - so workspace/executeCommand(snyk.getTreeView)
	// never reaches the real getTreeViewCommand. Swap in the real service, now that
	// deps (and the workspace registered via config.SetWorkspace) are available.
	realWorkspace := config.GetWorkspace(engine.GetConfiguration())
	issueProvider, ok := realWorkspace.(snyk.IssueProvider)
	if !ok {
		return fmt.Errorf("workspace does not implement snyk.IssueProvider")
	}
	// A real FolderRemediator (built the same way application/di/init.go builds
	// it for production) so snyk.remediationAgent.fixFolder scenarios exercise
	// the real command -> remyProvider.FixFolder wiring instead of failing with
	// "remediation agent is not enabled".
	folderRemediator, ok := remediation.NewRemyProvider(engine, nil).(remediation.FolderRemediator)
	if !ok {
		return fmt.Errorf("remediation.NewRemyProvider did not return a FolderRemediator")
	}
	// A real *code.Scanner (built the same way domain/ide/command/code_fix_diffs_test.go
	// builds one) so snyk.code.fixDiffs scenarios exercise the real command ->
	// AiFixHandler -> GetAutofixDiffs wiring instead of failing on a nil scanner.
	codeErrorReporter := code.NewCodeErrorReporter(error_reporting.NewTestErrorReporter(engine))
	fixDiffsCodeScanner := code.New(
		engine, performance.NewInstrumentor(), &snyk_api.FakeApiClient{CodeEnabled: true}, codeErrorReporter, nil,
		baseDeps.FeatureFlagService, baseDeps.Notifier, code.NewCodeInstrumentor(), codeErrorReporter,
		code.NewFakeCodeScannerClient, resolver, testutil.NewDrainedProgressTracker(),
	)
	baseDeps.CommandService = command.NewService(
		engine, engine.GetLogger(), baseDeps.AuthenticationService, baseDeps.FeatureFlagService, baseDeps.Notifier,
		baseDeps.LearnService, issueProvider, fixDiffsCodeScanner, nil, baseDeps.LdxSyncService,
		baseDeps.ConfigResolver, baseDeps.ScanStateAggregator.StateSnapshot, folderRemediator, baseDeps.ScanCtx,
	)

	loc, jsonRPCRecorder, deps := setupServer(s.scenarioT, engine, tokenService, WithDeps(baseDeps))
	// setupServer's own di.TestInit call unconditionally builds and registers a
	// second, empty workspace (config.SetWorkspace has no override option), which
	// would silently orphan the issueProvider baked into baseDeps.CommandService
	// above. Nothing has added a folder yet at this point, so restoring
	// realWorkspace here is safe and keeps every later config.GetWorkspace call
	// (folder registration, and the CommandService's own issue lookups)
	// consistent with the same workspace instance.
	config.SetWorkspace(engine.GetConfiguration(), realWorkspace)
	s.engine = engine
	s.loc = loc
	s.jsonRPCRecorder = jsonRPCRecorder
	s.deps = deps
	s.scanStateAggregator = realScanStateAggregator

	// Scenarios that save a file through the real didSave pipeline (as opposed to
	// the fake-scanner scenarios, which build a Folder directly) need Snyk Code
	// scanning enabled and an authenticated user, or the scan never runs.
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	deps.AuthenticationService.Provider().(*authentication.FakeAuthenticationProvider).IsAuthenticated = true
	return nil
}

// newConfigResolver mirrors di.TestInit's own resolver construction so the
// ScanStateAggregator built here resolves per-folder settings (e.g. product
// enablement) the same way production code does - a resolver without a
// prefixKeyResolver falls back to schema defaults, ignoring global settings
// set via configresolver.UserGlobalKey.
func (s *bddSteps) newConfigResolver(engine workflow.Engine) (*types.ConfigResolver, error) {
	fs := pflag.NewFlagSet("bdd-delta-fail-open-config", pflag.ContinueOnError)
	types.RegisterAllConfigurations(fs)
	if err := engine.GetConfiguration().AddFlagSet(fs); err != nil {
		return nil, fmt.Errorf("adding flag set failed: %w", err)
	}
	fm := workflow.ConfigurationOptionsFromFlagset(fs)
	resolver := types.NewConfigResolver(engine.GetLogger())
	prefixKeyResolver := configresolver.New(engine.GetConfiguration(), fm)
	resolver.SetPrefixKeyResolver(prefixKeyResolver, engine.GetConfiguration(), fm)
	return resolver, nil
}

func (s *bddSteps) theEditorSendsTheInitializeRequest(ctx context.Context) error {
	rsp, err := s.loc.Client.Call(ctx, "initialize", nil)
	if err != nil {
		return fmt.Errorf("initialize call failed: %w", err)
	}
	if err := rsp.UnmarshalResult(&s.initResult); err != nil {
		return fmt.Errorf("unmarshalling initialize result failed: %w", err)
	}
	s.engine.GetConfiguration().Set(types.SettingIsLspInitialized, true)
	return nil
}

func (s *bddSteps) theServerRespondsWithItsCapabilities() error {
	if s.initResult.ServerInfo.Name != config.LsServerName {
		return fmt.Errorf("expected server info name %q, got %q", config.LsServerName, s.initResult.ServerInfo.Name)
	}
	if s.initResult.ServerInfo.Version != config.LsProtocolVersion {
		return fmt.Errorf("expected protocol version %q, got %q", config.LsProtocolVersion, s.initResult.ServerInfo.Version)
	}
	if s.initResult.Capabilities.TextDocumentSync == nil {
		return fmt.Errorf("expected capabilities to be populated, got a zero value")
	}
	return nil
}

// ensureLspInitialized calls the "initialize" request exactly once per
// scenario, ahead of the first real settings/dialog call. Both
// workspace/didChangeConfiguration and workspace/executeCommand are only
// meaningful after the LSP initialize handshake, mirroring how a real editor
// drives the protocol.
func (s *bddSteps) ensureLspInitialized(ctx context.Context) error {
	if s.initialized {
		return nil
	}
	if _, err := s.loc.Client.Call(ctx, "initialize", types.InitializeParams{}); err != nil {
		return fmt.Errorf("initialize call failed: %w", err)
	}
	s.initialized = true
	return nil
}

// aDeveloperSavesTheLlmProviderAndEndpoint drives the real
// workspace/didChangeConfiguration request an editor sends when a developer
// changes and saves settings in the configuration dialog.
func (s *bddSteps) aDeveloperSavesTheLlmProviderAndEndpoint(ctx context.Context, provider, endpoint string) error {
	if err := s.ensureLspInitialized(ctx); err != nil {
		return err
	}
	params := types.DidChangeConfigurationParams{
		Settings: types.LspConfigurationParam{
			Settings: map[string]*types.ConfigSetting{
				types.SettingLlmProvider: {Value: provider, Changed: true},
				types.SettingLlmBaseUrl:  {Value: endpoint, Changed: true},
			},
		},
	}
	if _, err := s.loc.Client.Call(ctx, "workspace/didChangeConfiguration", params); err != nil {
		return fmt.Errorf("workspace/didChangeConfiguration call failed: %w", err)
	}
	s.savedLlmProvider = provider
	s.savedLlmBaseUrl = endpoint
	return nil
}

// aDeveloperSavesTheLlmProviderAndModel drives the real
// workspace/didChangeConfiguration request for a provider (e.g. ollama,
// litellm) that remy-cli-extension requires an explicit model for.
func (s *bddSteps) aDeveloperSavesTheLlmProviderAndModel(ctx context.Context, provider, model string) error {
	if err := s.ensureLspInitialized(ctx); err != nil {
		return err
	}
	params := types.DidChangeConfigurationParams{
		Settings: types.LspConfigurationParam{
			Settings: map[string]*types.ConfigSetting{
				types.SettingLlmProvider: {Value: provider, Changed: true},
				types.SettingLlmModel:    {Value: model, Changed: true},
			},
		},
	}
	if _, err := s.loc.Client.Call(ctx, "workspace/didChangeConfiguration", params); err != nil {
		return fmt.Errorf("workspace/didChangeConfiguration call failed: %w", err)
	}
	s.savedLlmProvider = provider
	s.savedLlmModel = model
	return nil
}

// theDeveloperReopensTheConfigurationDialog drives the real
// workspace/executeCommand request the menubar sends to render the
// configuration dialog, and stashes the returned HTML for the Then steps.
func (s *bddSteps) theDeveloperReopensTheConfigurationDialog(ctx context.Context) error {
	if err := s.ensureLspInitialized(ctx); err != nil {
		return err
	}
	response, err := s.loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.WorkspaceConfigurationCommand,
		Arguments: []any{},
	})
	if err != nil {
		return fmt.Errorf("workspace/executeCommand call failed: %w", err)
	}
	var html string
	if err := response.UnmarshalResult(&html); err != nil {
		return fmt.Errorf("unmarshalling configuration dialog result failed: %w", err)
	}
	if html == "" {
		return fmt.Errorf("expected non-empty configuration dialog HTML")
	}
	s.dialogHTML = html
	return nil
}

// theDialogDoesNotRenderAmbientCanaryOrLlmSettings checks the IDE HTML
// settings page. Ambient Canary still reads these settings and supplies
// them itself; this page does not render the controls.
func (s *bddSteps) theDialogDoesNotRenderAmbientCanaryOrLlmSettings() error {
	forbidden := []string{
		"ambient_canary_autonomy",
		"Ambient Canary autonomy",
		"<h2>Autonomous remediation</h2>",
		`id="llm_provider"`,
		`id="llm_model"`,
		`id="llm_base_url"`,
	}
	for _, needle := range forbidden {
		if strings.Contains(s.dialogHTML, needle) {
			return fmt.Errorf("configuration dialog must not render %q", needle)
		}
	}
	return nil
}

// theLanguageServerHasPersistedTheChosenLlmProviderAnd reads the persisted
// LLM settings back from configuration after a
// workspace/didChangeConfiguration save.
func (s *bddSteps) theLanguageServerHasPersistedTheChosenLlmProviderAnd(field string) error {
	conf := s.engine.GetConfiguration()
	gotProvider := types.GetGlobalString(conf, types.SettingLlmProvider)
	if gotProvider != s.savedLlmProvider {
		return fmt.Errorf("expected persisted LLM provider %q, got %q", s.savedLlmProvider, gotProvider)
	}
	switch field {
	case "model":
		gotModel := types.GetGlobalString(conf, types.SettingLlmModel)
		if gotModel != s.savedLlmModel {
			return fmt.Errorf("expected persisted LLM model %q, got %q", s.savedLlmModel, gotModel)
		}
	case "endpoint":
		gotEndpoint := types.GetGlobalString(conf, types.SettingLlmBaseUrl)
		if gotEndpoint != s.savedLlmBaseUrl {
			return fmt.Errorf("expected persisted LLM endpoint %q, got %q", s.savedLlmBaseUrl, gotEndpoint)
		}
	default:
		return fmt.Errorf("unknown persisted LLM field %q", field)
	}
	return nil
}

func (s *bddSteps) theLanguageServerHasNoPersistedLlmProvider() error {
	gotProvider := types.GetGlobalString(s.engine.GetConfiguration(), types.SettingLlmProvider)
	if gotProvider != "" {
		return fmt.Errorf("expected no persisted LLM provider, got %q", gotProvider)
	}
	return nil
}

func (s *bddSteps) theDialogContainsNoLlmApiKeyField() error {
	if strings.Contains(strings.ToLower(s.dialogHTML), "llm_api_key") {
		return fmt.Errorf("configuration dialog must never contain an LLM API key field")
	}
	return nil
}

func (s *bddSteps) aWorkspaceFolderIsOpen() error {
	folderPath := types.FilePath(s.scenarioT.TempDir())
	initParams := types.InitializeParams{
		WorkspaceFolders: []types.WorkspaceFolder{
			{Uri: uri.PathToUri(folderPath), Name: "bdd-folder"},
		},
	}
	if _, err := s.loc.Client.Call(s.scenarioT.Context(), "initialize", initParams); err != nil {
		return fmt.Errorf("initialize call failed: %w", err)
	}

	disableAutoScan(s.scenarioT, s.engine.GetConfiguration())

	if _, err := s.loc.Client.Call(s.scenarioT.Context(), "initialized", types.InitializedParams{}); err != nil {
		return fmt.Errorf("initialized call failed: %w", err)
	}
	types.WaitForLspInitialized(s.engine.GetConfiguration())

	s.folderPath = folderPath
	return nil
}

// waitForFolderConfigNotification polls $/snyk.configuration notifications
// (didChangeConfiguration processing runs in the background) until one
// carrying this scenario's folder satisfies match. Notifications are
// delivered to the test's jrpc2 client on a goroutine per received message,
// so two notifications sent moments apart are not guaranteed to be recorded
// in send order; scanning for a match rather than trusting the recorder's
// last entry keeps the wait correct regardless of that delivery order.
func (s *bddSteps) waitForFolderConfigNotification(match func(types.LspFolderConfig) bool) (types.LspFolderConfig, error) {
	deadline := time.Now().Add(bddAwaitTimeout)
	var lastSeen types.LspFolderConfig
	sawFolder := false
	for {
		notifications := s.jsonRPCRecorder.FindNotificationsByMethod("$/snyk.configuration")
		for _, notification := range notifications {
			var param types.LspConfigurationParam
			if err := notification.UnmarshalParams(&param); err != nil {
				continue
			}
			for _, fc := range param.FolderConfigs {
				if !folderConfigPathsMatch(fc.FolderPath, s.folderPath) {
					continue
				}
				lastSeen = fc
				sawFolder = true
				if match(fc) {
					return fc, nil
				}
			}
		}
		if time.Now().After(deadline) {
			if sawFolder {
				return lastSeen, fmt.Errorf("no matching $/snyk.configuration notification found for folder %s within timeout", s.folderPath)
			}
			return types.LspFolderConfig{}, fmt.Errorf("no $/snyk.configuration notification found for folder %s", s.folderPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *bddSteps) theFolderHasNoAmbientCanaryAutonomyOverride() error {
	fc, err := s.waitForFolderConfigNotification(func(fc types.LspFolderConfig) bool {
		return fc.Settings[types.SettingAmbientCanaryAutonomy] == nil
	})
	if err != nil {
		return err
	}
	if setting := fc.Settings[types.SettingAmbientCanaryAutonomy]; setting != nil {
		return fmt.Errorf("expected no ambient_canary_autonomy override, got %v", setting.Value)
	}
	return nil
}

func (s *bddSteps) theEditorSetsTheFoldersAmbientCanaryAutonomyTo(ctx context.Context, autonomy string) error {
	s.jsonRPCRecorder.ClearNotifications()
	params := types.DidChangeConfigurationParams{
		Settings: types.LspConfigurationParam{
			FolderConfigs: []types.LspFolderConfig{
				{
					FolderPath: s.folderPath,
					Settings: map[string]*types.ConfigSetting{
						types.SettingAmbientCanaryAutonomy: {Value: autonomy, Changed: true},
					},
				},
			},
		},
	}
	if _, err := s.loc.Client.Call(ctx, "workspace/didChangeConfiguration", params); err != nil {
		return fmt.Errorf("didChangeConfiguration call failed: %w", err)
	}
	return nil
}

func (s *bddSteps) theFoldersEffectiveAmbientCanaryAutonomyIs(autonomy string) error {
	fc, err := s.waitForFolderConfigNotification(func(fc types.LspFolderConfig) bool {
		setting := fc.Settings[types.SettingAmbientCanaryAutonomy]
		return setting != nil && setting.Value == autonomy
	})
	if err != nil {
		return err
	}
	setting := fc.Settings[types.SettingAmbientCanaryAutonomy]
	if setting == nil {
		return fmt.Errorf("expected ambient_canary_autonomy override %q, got no override", autonomy)
	}
	if setting.Value != autonomy {
		return fmt.Errorf("expected ambient_canary_autonomy override %q, got %v", autonomy, setting.Value)
	}
	return nil
}

func (s *bddSteps) deltaFindingsAreEnabled() error {
	s.engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)
	return nil
}

func (s *bddSteps) developerSavesFileWithSecurityIssue() error {
	filePath, fileDir := code.TempWorkdirWithIssues(s.scenarioT)
	s.deltaFilePath = filePath
	s.deltaFileDir = fileDir
	// Nothing in production seeds a folder's scan-state entries (see
	// ScanStateAggregator.Init); without this, SetScanInProgress/SetScanDone
	// find no existing key and silently no-op, so the tree view never sees the
	// folder as scanned. Mirrors the pattern in configuration_test.go.
	s.scanStateAggregator.Init([]types.FilePath{fileDir})
	sendFileSavedMessage(s.scenarioT, s.engine, filePath, fileDir, s.loc, s.deps)

	// The scan triggered by didSave completes asynchronously. Steps reused as
	// "the developer has saved..." go straight on to a pull/tree-view query with
	// no assertion of their own to retry, so this step must wait for the scan's
	// own push notification (proof the scan finished) before returning.
	if _, found := s.awaitPublishedDiagnostics(filePath); !found {
		return fmt.Errorf("timed out waiting for the scan of %s to complete", filePath)
	}
	return nil
}

// findPublishedDiagnostics returns the most recently recorded
// textDocument/publishDiagnostics payload for filePath. A folder's scan can
// publish more than once (once per product processed), so the latest
// notification is the one reflecting every product's cached issues.
func (s *bddSteps) findPublishedDiagnostics(filePath types.FilePath) ([]types.Diagnostic, bool) {
	notifications := s.jsonRPCRecorder.FindNotificationsByMethod("textDocument/publishDiagnostics")
	var diagnostics []types.Diagnostic
	found := false
	for _, n := range notifications {
		var params types.PublishDiagnosticsParams
		if err := n.UnmarshalParams(&params); err != nil {
			continue
		}
		if params.URI == uri.PathToUri(filePath) {
			diagnostics = params.Diagnostics
			found = true
		}
	}
	return diagnostics, found
}

func (s *bddSteps) editorIsNotifiedOfTheSecurityIssue() error {
	diagnostics, found := s.awaitPublishedDiagnostics(s.deltaFilePath)
	if !found {
		return fmt.Errorf("expected the editor to be notified of the security issue, got no diagnostics published for %s (findings appear to have been filtered out)", s.deltaFilePath)
	}
	if len(diagnostics) == 0 {
		return fmt.Errorf("expected the editor to be notified of the security issue, got an empty diagnostics payload")
	}
	return nil
}

// theDeveloperAsksSnykToFixTheIssueWithAi drives the real snyk.code.fixDiffs command end
// to end: real LSP request -> real command dispatch -> the real codeFixDiffs command ->
// the real AiFixHandler state machine -> the real Notifier. GetAutofixDiffs is driven to
// its deterministic, network-free error branch (no bundle hash registered for the issue's
// content root), the same way domain/ide/command/code_fix_diffs_test.go's
// Test_codeFixDiffs_Execute_SendsAiFixNotification does, so the scenario is fast and
// reliable without a real Code Scanner backend.
func (s *bddSteps) theDeveloperAsksSnykToFixTheIssueWithAi(ctx context.Context) error {
	s.scenarioT.Cleanup(code.ResetHTMLRenderer)

	diagnostics, found := s.awaitPublishedDiagnostics(s.deltaFilePath)
	if !found || len(diagnostics) == 0 {
		return fmt.Errorf("expected the editor to have been notified of the security issue, got no diagnostics published for %s", s.deltaFilePath)
	}
	// Diagnostic.Data.Id carries the same occurrence-unique key
	// (AdditionalData.Key) that the workspace's IssueProvider looks issues up
	// by (see Folder.Issue) - so the fix command must be addressed by that key.
	issueID := diagnostics[0].Data.Id
	if issueID == "" {
		return fmt.Errorf("expected the scanned issue's diagnostic to carry a non-empty id, got none")
	}

	s.jsonRPCRecorder.ClearNotifications()
	if _, err := s.loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.CodeFixDiffsCommand,
		Arguments: []any{issueID},
	}); err != nil {
		return fmt.Errorf("workspace/executeCommand(%s) call failed: %w", types.CodeFixDiffsCommand, err)
	}
	return nil
}

// waitForAiFixNotification polls for the $/snyk.aiFix notification the codeFixDiffs
// command sends once its (synchronous, in this deterministic-error scenario) background
// fix attempt finishes.
func (s *bddSteps) waitForAiFixNotification() (types.AiFixNotification, error) {
	var aiFix types.AiFixNotification
	found := s.awaitCondition(func() bool {
		notifications := s.jsonRPCRecorder.FindNotificationsByMethod("$/snyk.aiFix")
		if len(notifications) == 0 {
			return false
		}
		return notifications[len(notifications)-1].UnmarshalParams(&aiFix) == nil
	})
	if !found {
		return types.AiFixNotification{}, fmt.Errorf("no $/snyk.aiFix notification received within timeout")
	}
	return aiFix, nil
}

func (s *bddSteps) theEditorReceivesAStructuredAiFixResultForTheIssue() error {
	aiFix, err := s.waitForAiFixNotification()
	if err != nil {
		return err
	}
	if aiFix.IssueId == "" {
		return fmt.Errorf("expected the $/snyk.aiFix notification to identify the issue, got an empty issue id")
	}
	if aiFix.Status == "" {
		return fmt.Errorf("expected the $/snyk.aiFix notification to carry a fix status, got an empty status")
	}
	if aiFix.Fixes == nil {
		return fmt.Errorf("expected the $/snyk.aiFix notification to carry a fix results list, got none")
	}
	return nil
}

const (
	bddPollInterval = 50 * time.Millisecond
	bddAwaitTimeout = 5 * time.Second
	// Only ends a hung scan; even if every scan hangs, the suite stays within go test's default 10m timeout.
	bddScanTimeout = 40 * time.Second
)

// awaitCondition polls condition until it returns true or bddAwaitTimeout elapses.
func (s *bddSteps) awaitCondition(condition func() bool) bool {
	return s.awaitConditionFor(bddAwaitTimeout, condition)
}

// awaitConditionFor polls condition until it returns true or timeout elapses.
// It never calls t.Fatal/FailNow - callers turn a timeout into their own
// descriptive error, so a failing scenario reports what was actually wrong
// (e.g. "empty diagnostics payload") instead of a generic aborted-step message.
func (s *bddSteps) awaitConditionFor(timeout time.Duration, condition func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if condition() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(bddPollInterval)
	}
}

func (s *bddSteps) workingDirectoryScansFinished() bool {
	return s.scanStateAggregator.StateSnapshot().AllScansFinishedWorkingDirectory
}

// awaitPublishedDiagnostics waits for a publishDiagnostics notification for
// filePath to arrive, without asserting on its content - callers decide what
// counts as a passing payload (including an empty one, for RED evidence).
// The scan wait is capped at bddScanTimeout; once scans finish, only
// notification delivery remains and the bddAwaitTimeout limit starts then.
func (s *bddSteps) awaitPublishedDiagnostics(filePath types.FilePath) ([]types.Diagnostic, bool) {
	var diagnostics []types.Diagnostic
	var found bool
	published := func() bool {
		diagnostics, found = s.findPublishedDiagnostics(filePath)
		return found
	}
	if s.awaitConditionFor(bddScanTimeout, func() bool {
		return published() || s.workingDirectoryScansFinished()
	}) && !found {
		s.awaitCondition(published)
	}
	return diagnostics, found
}

func (s *bddSteps) editorAsksForWorkspaceDiagnostics(ctx context.Context) error {
	rsp, err := s.loc.Client.Call(ctx, "workspace/diagnostic", types.WorkspaceDiagnosticParams{})
	if err != nil {
		return fmt.Errorf("workspace/diagnostic call failed: %w", err)
	}
	var report types.WorkspaceDiagnosticReport
	if err := rsp.UnmarshalResult(&report); err != nil {
		return fmt.Errorf("unmarshalling workspace/diagnostic result failed: %w", err)
	}
	s.lastDiagnostics = nil
	for _, item := range report.Items {
		if item.URI == uri.PathToUri(s.deltaFilePath) {
			s.lastDiagnostics = append(s.lastDiagnostics, item.Items...)
		}
	}
	return nil
}

func (s *bddSteps) editorAsksForFileDiagnostics(ctx context.Context) error {
	rsp, err := s.loc.Client.Call(ctx, "textDocument/diagnostic", types.DocumentDiagnosticParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(s.deltaFilePath)},
	})
	if err != nil {
		return fmt.Errorf("textDocument/diagnostic call failed: %w", err)
	}
	var report types.RelatedFullDocumentDiagnosticReport
	if err := rsp.UnmarshalResult(&report); err != nil {
		return fmt.Errorf("unmarshalling textDocument/diagnostic result failed: %w", err)
	}
	s.lastDiagnostics = report.Items
	return nil
}

func (s *bddSteps) editorIsToldAboutTheSecurityIssue() error {
	if len(s.lastDiagnostics) == 0 {
		return fmt.Errorf("expected the editor to be told about the security issue, got an empty diagnostics payload")
	}
	return nil
}

func (s *bddSteps) editorAsksForTheIssueTreeView(ctx context.Context) error {
	rsp, err := s.loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command: types.GetTreeView,
	})
	if err != nil {
		return fmt.Errorf("workspace/executeCommand(%s) call failed: %w", types.GetTreeView, err)
	}
	if err := rsp.UnmarshalResult(&s.lastTreeViewHTML); err != nil {
		return fmt.Errorf("unmarshalling %s result failed: %w", types.GetTreeView, err)
	}
	return nil
}

// issueTreeViewShowsTheSecurityIssue re-fetches the tree view HTML until it
// contains the issue. The scan goroutine records SetScanDone (which flips the
// tree's per-product state to "scan complete", the gate for rendering file/issue
// nodes) just after publishing diagnostics, not before - so a tree view fetched
// immediately after the diagnostics-published wait in developerSavesFileWithSecurityIssue
// can still race the aggregator update. Re-fetching tolerates that ordering the
// same way awaitPublishedDiagnostics tolerates the scan's own async completion.
func (s *bddSteps) issueTreeViewShowsTheSecurityIssue(ctx context.Context) error {
	found := s.awaitCondition(func() bool {
		if err := s.editorAsksForTheIssueTreeView(ctx); err != nil {
			return false
		}
		return strings.Contains(s.lastTreeViewHTML, "tree-node-issue")
	})
	if !found {
		return fmt.Errorf("expected the issue tree view to contain a security issue, it did not")
	}
	return nil
}

func (s *bddSteps) theWorkspaceFoldersOrganizationWas(org, source string) error {
	fileDir := types.FilePath(s.scenarioT.TempDir())
	s.deltaFileDir = fileDir

	conf := s.engine.GetConfiguration()
	if source == "chosen in settings" {
		types.SetPreferredOrgAndOrgSetByUser(conf, fileDir, org, true)
	} else {
		types.SetAutoDeterminedOrg(conf, fileDir, org)
	}
	return nil
}

func (s *bddSteps) theGlobalOrganizationWasChosenInSettings(org string) error {
	conf := s.engine.GetConfiguration()
	conf.AddDefaultValue(configuration.ORGANIZATION, nil)
	config.SetOrganization(conf, org)
	return nil
}

func (s *bddSteps) theAccountDefaultOrganizationIs(org string) error {
	conf := s.engine.GetConfiguration()
	config.ResetOrganization(conf)
	conf.AddDefaultValue(configuration.ORGANIZATION, configuration.ImmutableDefaultValueFunction(org))
	return nil
}

func (s *bddSteps) theWorkspaceFolderHasNoFolderSpecificOrganization() error {
	s.deltaFileDir = types.FilePath(s.scenarioT.TempDir())
	return nil
}

func (s *bddSteps) theWorkspaceFolderHasAutoSelectionTurnedOffWithoutAFolderOrganization() error {
	fileDir := types.FilePath(s.scenarioT.TempDir())
	s.deltaFileDir = fileDir
	types.SetPreferredOrgAndOrgSetByUser(s.engine.GetConfiguration(), fileDir, "", true)
	return nil
}

func (s *bddSteps) snykCodeIsNotEnabledForThatOrganization() error {
	if s.deltaFileDir == "" {
		return errors.New("no workspace folder organization was set up for this scenario")
	}
	addFolderToWorkspace(s.scenarioT, s.engine, s.deps, s.deltaFileDir)
	s.scanStateAggregator.Init([]types.FilePath{s.deltaFileDir})
	s.scanStateAggregator.SetScanDone(s.deltaFileDir, product.ProductCode, false, errors.New(utils.ErrSnykCodeNotEnabled))
	return nil
}

func (s *bddSteps) theCodeNodeTooltipStartsWith(tooltip string) error {
	if s.lastTreeViewHTML == "" {
		return errors.New("no tree view HTML was captured by the When step")
	}
	expected := `title="` + html.EscapeString(tooltip)
	if !strings.Contains(s.lastTreeViewHTML, expected) {
		return fmt.Errorf("expected the issue tree view to contain a tooltip starting with %q, it did not", tooltip)
	}
	return nil
}

// developerHasEstablishedBaseline seeds a persisted baseline for product.ProductCode
// containing one known issue, using scanPersister.Add() directly. GitPersistenceProvider's
// commit-hash lookup is a pure in-memory/disk cache populated only by Add() - it never
// shells out to git - so any non-empty commit hash string is sufficient here.
func (s *bddSteps) developerHasEstablishedBaseline() error {
	fileDir := types.FilePath(s.scenarioT.TempDir())
	filePath := types.FilePath(filepath.Join(string(fileDir), "app.go"))
	s.deltaFileDir = fileDir
	s.deltaFilePath = filePath

	// Add() alone never creates the on-disk cache directory - only Init() does,
	// and this step bypasses the normal folder-registration/trust flow that
	// would otherwise call it.
	if err := s.scanPersister.Init([]types.FilePath{fileDir}); err != nil {
		return err
	}

	knownIssue := &snyk.Issue{
		ID:               "known-issue",
		AffectedFilePath: filePath,
		Severity:         types.Medium,
		Product:          product.ProductCode,
		Message:          "known code issue",
		AdditionalData:   snyk.CodeIssueData{Key: "key-known"},
	}
	return s.scanPersister.Add(fileDir, "baseline-1", []types.Issue{knownIssue}, product.ProductCode)
}

// bddFakeScanner is a minimal scanner.Scanner used only for the regression and
// mixed-products BDD scenarios, where the fixed single-issue fake Code API service
// cannot represent two distinct issues (an existing one plus a newly introduced
// one) or two products in a single scan. It calls processResults once per entry in
// scans, exercising the real Folder/persistence/filter chain end to end.
type bddFakeScanner struct {
	scans []types.ScanData
}

func (f *bddFakeScanner) Init(_ context.Context) error { return nil }

func (f *bddFakeScanner) RegisterCancelCallback(types.FilePath, func()) {}

func (f *bddFakeScanner) Scan(ctx context.Context, path types.FilePath, processResults types.ScanResultProcessor, postActionFunc types.PostAction) {
	for _, scanData := range f.scans {
		scanData.Path = path
		scanData.UpdateGlobalCache = true
		processResults(ctx, scanData)
	}
	if postActionFunc != nil {
		postActionFunc()
	}
}

var _ scanner.Scanner = (*bddFakeScanner)(nil)

// runScanWithFakeScanner registers a real Folder backed by sc and triggers a real,
// synchronous scan of s.deltaFilePath through it.
func (s *bddSteps) runScanWithFakeScanner(sc *bddFakeScanner) error {
	conf := s.engine.GetConfiguration()
	folder := workspace.NewFolder(conf, s.engine.GetLogger(), s.deltaFileDir, "Test", sc,
		s.deps.HoverService, s.deps.ScanNotifier, s.deps.Notifier, s.scanPersister,
		s.scanStateAggregator, featureflag.NewFakeService(), s.deps.ConfigResolver, s.engine)
	config.GetWorkspace(conf).AddFolder(folder)

	folderConfig := config.GetFolderConfigFromEngine(s.engine, testutil.DefaultConfigResolver(s.engine), s.deltaFileDir, s.engine.GetLogger())
	s.deps.FeatureFlagService.PopulateFolderConfig(folderConfig)

	folder.ScanFile(s.scenarioT.Context(), s.deltaFilePath)
	return nil
}

func (s *bddSteps) developerSavesFileWithNewIssueAlongsideKnown() error {
	newIssue := &snyk.Issue{
		ID:               "new-issue",
		AffectedFilePath: s.deltaFilePath,
		Severity:         types.High,
		Product:          product.ProductCode,
		Message:          "newly introduced code issue",
		AdditionalData:   snyk.CodeIssueData{Key: "key-new"},
		FindingId:        newIssueFindingID,
	}
	return s.runScanWithFakeScanner(&bddFakeScanner{scans: []types.ScanData{
		{Product: product.ProductCode, Issues: []types.Issue{newIssue, s.knownCodeIssue()}},
	}})
}

func (s *bddSteps) developerSavesFileWithOnlyKnownIssue() error {
	return s.runScanWithFakeScanner(&bddFakeScanner{scans: []types.ScanData{
		{Product: product.ProductCode, Issues: []types.Issue{s.knownCodeIssue()}},
	}})
}

const newIssueFindingID = "finding-new"

func (s *bddSteps) knownCodeIssue() *snyk.Issue {
	return &snyk.Issue{
		ID:               "known-issue",
		AffectedFilePath: s.deltaFilePath,
		Severity:         types.Medium,
		Product:          product.ProductCode,
		Message:          "known code issue",
		AdditionalData:   snyk.CodeIssueData{Key: "key-known"},
		FindingId:        "finding-known",
	}
}

// developerHasACodeIssueFoundBySnyk seeds a real Code issue into a real Folder via the
// existing fake-scanner harness (runScanWithFakeScanner/bddFakeScanner) rather than driving
// the real Code scanner's full didSave pipeline: that pipeline's background
// reference-branch scan (DelegatingConcurrentScanner.Scan's scanBaseBranch) races the
// freshly-cached issue and can clear it before this scenario's fix command runs, since
// code.TempWorkdirWithIssues's throwaway git repo has no commits for the base scan to
// check out.
func (s *bddSteps) developerHasACodeIssueFoundBySnyk() error {
	fileDir := types.FilePath(s.scenarioT.TempDir())
	filePath := types.FilePath(filepath.Join(string(fileDir), "app.go"))
	s.deltaFileDir = fileDir
	s.deltaFilePath = filePath

	issue := &snyk.Issue{
		ID:               "code-issue-ai-fix",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductCode,
		Message:          "a code security issue",
		AdditionalData:   snyk.CodeIssueData{Key: "key-ai-fix"},
		FindingId:        "finding-ai-fix",
	}
	return s.runScanWithFakeScanner(&bddFakeScanner{scans: []types.ScanData{
		{Product: product.ProductCode, Issues: []types.Issue{issue}},
	}})
}

func (s *bddSteps) editorNotifiedOfOnlyNewIssue() error {
	diagnostics, found := s.awaitPublishedDiagnostics(s.deltaFilePath)
	if !found {
		return fmt.Errorf("expected a textDocument/publishDiagnostics notification for %s, got none", s.deltaFilePath)
	}
	if len(diagnostics) != 1 {
		return fmt.Errorf("expected exactly one diagnostic (only the newly introduced issue), got %d: %+v", len(diagnostics), diagnostics)
	}
	if diagnostics[0].Code != "new-issue" {
		return fmt.Errorf("expected the newly introduced issue %q, got %q", "new-issue", diagnostics[0].Code)
	}
	return nil
}

// theDeveloperAsksSnykToFixAFolder drives the real snyk.remediationAgent.fixFolder
// command end to end: real LSP request -> real command dispatch -> real
// remyProvider.FixFolder -> real gafRunner -> real buildRemyFixConfig -> a real
// workflow.Engine invocation. Only the "fix" workflow itself is substituted -
// it is an externally-downloaded CLI extension, not a compiled dependency of
// snyk-ls - and it captures the exact provider/model config keys it receives
// instead of running an LLM, proving the real wiring rather than stubbing out
// buildRemyFixConfig/gafRunner themselves.
func (s *bddSteps) theDeveloperAsksSnykToFixAFolder(ctx context.Context) error {
	if err := s.ensureLspInitialized(ctx); err != nil {
		return err
	}

	repoDir, err := createGitRepoForFix(s.scenarioT)
	if err != nil {
		return fmt.Errorf("failed to create git repo for fix: %w", err)
	}
	return s.callFixFolder(ctx, string(uri.PathToUri(types.FilePath(repoDir))))
}

// The fix runs in the registered workspace folder itself, so the root argument
// resolves to the folder whose delta state scopes the run.
func (s *bddSteps) theDeveloperAsksSnykToFixTheWorkspaceFolder(ctx context.Context) error {
	if err := s.ensureLspInitialized(ctx); err != nil {
		return err
	}
	if err := initCleanGitRepo(string(s.deltaFileDir)); err != nil {
		return fmt.Errorf("failed to make the workspace folder a git repo: %w", err)
	}
	folderURI := string(uri.PathToUri(s.deltaFileDir))
	return s.callFixFolder(ctx, folderURI, folderURI)
}

func (s *bddSteps) callFixFolder(ctx context.Context, args ...any) error {
	fixWorkflowID := workflow.NewWorkflowIdentifier("fix")
	if _, ok := s.engine.GetWorkflow(fixWorkflowID); !ok {
		// Without the issue-ids flag, gafRunner treats the workflow as an older
		// remy and drops the scope.
		fs := pflag.NewFlagSet("", pflag.ContinueOnError)
		fs.String("issue-ids", "", "")
		flagset := workflow.ConfigurationOptionsFromFlagset(fs)
		callback := func(invocation workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
			s.fixRan = true
			s.fixCapturedProvider = invocation.GetConfiguration().GetString("provider")
			s.fixCapturedModel = invocation.GetConfiguration().GetString("model")
			s.fixCapturedIssueIDs = invocation.GetConfiguration().GetString("issue-ids")
			return nil, nil
		}
		if _, err := s.engine.Register(fixWorkflowID, flagset, callback); err != nil {
			return fmt.Errorf("failed to register test fix workflow: %w", err)
		}
	}

	_, callErr := s.loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.RemediationAgentFixFolderCommand,
		Arguments: args,
	})
	s.fixCommandErr = callErr
	return nil
}

func (s *bddSteps) theFixRunsScopedTo(issueIDs string) error {
	if s.fixCommandErr != nil {
		return fmt.Errorf("snyk.remediationAgent.fixFolder call failed: %w", s.fixCommandErr)
	}
	if !s.fixRan {
		return fmt.Errorf("expected the fix workflow to run, it did not")
	}
	if s.fixCapturedIssueIDs != issueIDs {
		return fmt.Errorf("expected the fix workflow to receive issue-ids %q, got %q", issueIDs, s.fixCapturedIssueIDs)
	}
	return nil
}

func (s *bddSteps) theFixDoesNotRun() error {
	if s.fixCommandErr != nil {
		return fmt.Errorf("snyk.remediationAgent.fixFolder call failed: %w", s.fixCommandErr)
	}
	if s.fixRan {
		return fmt.Errorf("expected the fix workflow not to run, it ran with issue-ids %q", s.fixCapturedIssueIDs)
	}
	return nil
}

func (s *bddSteps) theFixRunsWithTheChosenProviderAndModel() error {
	if s.fixCommandErr != nil {
		return fmt.Errorf("snyk.remediationAgent.fixFolder call failed: %w", s.fixCommandErr)
	}
	if s.fixCapturedProvider != s.savedLlmProvider {
		return fmt.Errorf("expected the fix workflow to receive provider %q, got %q", s.savedLlmProvider, s.fixCapturedProvider)
	}
	if s.fixCapturedModel != s.savedLlmModel {
		return fmt.Errorf("expected the fix workflow to receive model %q, got %q", s.savedLlmModel, s.fixCapturedModel)
	}
	return nil
}

// aFolderThatIsNotAGitRepository strips the .git directory from the security-issue fixture,
// so only a --remote-repo-url override, not a Git remote, can resolve a repository URL.
func (s *bddSteps) aFolderThatIsNotAGitRepository() error {
	return s.addSecurityIssueFolder(false)
}

// aFolderThatIsAGitRepositoryWithARemote keeps the fixture's Git repository and its remote.
func (s *bddSteps) aFolderThatIsAGitRepositoryWithARemote() error {
	return s.addSecurityIssueFolder(true)
}

func (s *bddSteps) addSecurityIssueFolder(keepGit bool) error {
	filePath, fileDir := code.TempWorkdirWithIssues(s.scenarioT)
	if !keepGit {
		if err := os.RemoveAll(filepath.Join(string(fileDir), ".git")); err != nil {
			return fmt.Errorf("failed to remove .git from fixture folder: %w", err)
		}
	}
	s.deltaFilePath = filePath
	s.deltaFileDir = fileDir
	s.folderPath = fileDir
	s.scanStateAggregator.Init([]types.FilePath{fileDir})
	addFolderToWorkspace(s.scenarioT, s.engine, s.deps, fileDir)
	return nil
}

// theDeveloperSetsAGlobalAdditionalParameter mirrors VS Code's storage shape: Additional
// Parameters is sent as one global string, which applyCliConfig files under
// SettingCliAdditionalOssParameters.
func (s *bddSteps) theDeveloperSetsAGlobalAdditionalParameter(ctx context.Context, param string) error {
	params := types.DidChangeConfigurationParams{
		Settings: types.LspConfigurationParam{
			Settings: map[string]*types.ConfigSetting{
				types.SettingAdditionalParameters: {Value: param, Changed: true},
			},
		},
	}
	if _, err := s.loc.Client.Call(ctx, "workspace/didChangeConfiguration", params); err != nil {
		return fmt.Errorf("didChangeConfiguration call failed: %w", err)
	}
	return nil
}

// theDeveloperSetsTheFoldersAdditionalParameter mirrors IntelliJ's storage shape:
// Additional Parameters is sent per folder.
func (s *bddSteps) theDeveloperSetsTheFoldersAdditionalParameter(ctx context.Context, param string) error {
	params := types.DidChangeConfigurationParams{
		Settings: types.LspConfigurationParam{
			FolderConfigs: []types.LspFolderConfig{
				{
					FolderPath: s.folderPath,
					Settings: map[string]*types.ConfigSetting{
						types.SettingAdditionalParameters: {Value: []string{param}, Changed: true},
					},
				},
			},
		},
	}
	if _, err := s.loc.Client.Call(ctx, "workspace/didChangeConfiguration", params); err != nil {
		return fmt.Errorf("didChangeConfiguration call failed: %w", err)
	}
	return nil
}

func (s *bddSteps) theDeveloperSavesAFileWithASecurityIssue(ctx context.Context) error {
	didSaveParams := sglsp.DidSaveTextDocumentParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(s.deltaFilePath)},
	}
	if _, err := s.loc.Client.Call(ctx, textDocumentDidSaveOperation, didSaveParams); err != nil {
		return fmt.Errorf("didSave call failed: %w", err)
	}
	diagnostics, found := s.awaitPublishedDiagnostics(s.deltaFilePath)
	if !found || len(diagnostics) == 0 {
		return fmt.Errorf("expected the scan to publish diagnostics for %s, got none", s.deltaFilePath)
	}
	// Diagnostic.Data.Id carries the same occurrence-unique key the workspace's
	// IssueProvider looks issues up by - see theDeveloperAsksSnykToFixTheIssueWithAi.
	issueID := diagnostics[0].Data.Id
	if issueID == "" {
		return fmt.Errorf("expected the scanned issue's diagnostic to carry a non-empty id, got none")
	}

	// The wire-level Diagnostic.Data.FindingId is a composite built from the issue's raw
	// finding id plus location - the ignore workflow is keyed on the raw id, so that is what
	// must be compared against what the ignore workflow actually receives.
	realWorkspace := config.GetWorkspace(s.engine.GetConfiguration())
	issueProvider, ok := realWorkspace.(snyk.IssueProvider)
	if !ok {
		return fmt.Errorf("workspace does not implement snyk.IssueProvider")
	}
	scannedIssue := issueProvider.Issue(issueID)
	if scannedIssue == nil {
		return fmt.Errorf("expected to find issue %q in the workspace", issueID)
	}
	s.scannedFindingId = scannedIssue.GetFindingId()

	// Once the issue is ignored the footer disappears, so the button state must be captured before.
	s.enableConsistentIgnoresForFolder()
	s.scenarioT.Cleanup(code.ResetHTMLRenderer)
	s.issueDetailsHtml, s.issueDetailsErr = s.fetchIssueDescriptionHtml(ctx, issueID)
	s.scannedIssueID = issueID
	return nil
}

// theDeveloperCreatesAnIgnoreForThatIssue files the ignore the way an editor's "ignore"
// action does. The real ignore-create workflow is replaced with a fake that captures its
// --remote-repo-url, the same way theDeveloperAsksSnykToFixAFolder substitutes the
// external "fix" workflow, so the scenario stays network-free.
func (s *bddSteps) theDeveloperCreatesAnIgnoreForThatIssue(ctx context.Context) error {
	issueID := s.scannedIssueID
	flagset := workflow.ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	callback := func(invocation workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
		s.ignoreCapturedRemoteRepoUrl = invocation.GetConfiguration().GetString(ignore_workflow.RemoteRepoUrlKey)
		s.ignoreCapturedFindingId = invocation.GetConfiguration().GetString(ignore_workflow.FindingsIdKey)
		payload := []byte(`{"status":"accepted"}`)
		return []workflow.Data{workflow.NewData(workflow.NewTypeIdentifier(ignore_workflow.WORKFLOWID_IGNORE_CREATE, "test"), "json", payload)}, nil
	}
	// EngineImpl.Register has no duplicate-registration guard - it always overwrites the
	// existing entry - so registering this fake unconditionally replaces the real ignore
	// workflow testutil.UnitTestWithEngine already registered.
	if _, err := s.engine.Register(ignore_workflow.WORKFLOWID_IGNORE_CREATE, flagset, callback); err != nil {
		return fmt.Errorf("failed to register test ignore workflow: %w", err)
	}

	s.jsonRPCRecorder.ClearNotifications()
	_, callErr := s.loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.SubmitIgnoreRequest,
		Arguments: []any{"create", issueID, "wont_fix", "test reason", "2099-01-01"},
	})
	s.ignoreCommandErr = callErr
	return nil
}

func (s *bddSteps) theIgnoreIsFiledForRepository(repoUrl string) error {
	if s.ignoreCommandErr != nil {
		return fmt.Errorf("snyk.submitIgnoreRequest call failed: %w", s.ignoreCommandErr)
	}
	if s.ignoreCapturedRemoteRepoUrl != repoUrl {
		return fmt.Errorf("expected the ignore workflow to receive repository URL %q, got %q", repoUrl, s.ignoreCapturedRemoteRepoUrl)
	}
	return nil
}

func (s *bddSteps) theIgnoreIsFiledAgainstTheFindingTheScanProduced() error {
	if s.ignoreCommandErr != nil {
		return fmt.Errorf("snyk.submitIgnoreRequest call failed: %w", s.ignoreCommandErr)
	}
	if s.scannedFindingId == "" {
		return fmt.Errorf("expected the scanned issue to carry a non-empty finding id")
	}
	if s.ignoreCapturedFindingId != s.scannedFindingId {
		return fmt.Errorf("expected the ignore workflow to receive finding id %q, got %q", s.scannedFindingId, s.ignoreCapturedFindingId)
	}
	return nil
}

func (s *bddSteps) theIssueShowsAsIgnored(ctx context.Context) error {
	rsp, err := s.loc.Client.Call(ctx, "textDocument/diagnostic", types.DocumentDiagnosticParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(s.deltaFilePath)},
	})
	if err != nil {
		return fmt.Errorf("textDocument/diagnostic call failed: %w", err)
	}
	var report types.RelatedFullDocumentDiagnosticReport
	if err := rsp.UnmarshalResult(&report); err != nil {
		return fmt.Errorf("unmarshalling textDocument/diagnostic result failed: %w", err)
	}
	if len(report.Items) == 0 {
		return fmt.Errorf("expected diagnostics for %s, got none", s.deltaFilePath)
	}
	for _, diagnostic := range report.Items {
		if diagnostic.Data.IsIgnored {
			return nil
		}
	}
	return fmt.Errorf("expected the issue to show as ignored, none of the %d diagnostics for %s were", len(report.Items), s.deltaFilePath)
}

func (s *bddSteps) noErrorNotificationIsShownToTheDeveloper() error {
	notifications := s.jsonRPCRecorder.FindNotificationsByMethod("window/showMessage")
	if len(notifications) > 0 {
		return fmt.Errorf("expected no window/showMessage notification, got %d", len(notifications))
	}
	return nil
}

// enableConsistentIgnoresForFolder writes the Snyk Code Consistent Ignores flag directly
// into the folder's feature-flag config cache, the value PopulateFolderConfig would
// otherwise set from a live API fetch. The BDD harness wires the real, network-backed
// featureflag.Service into the command service (aRunningLanguageServer), so scenarios
// need this deterministic path to render the CCI-gated ignore button at all.
func (s *bddSteps) enableConsistentIgnoresForFolder() {
	folderConfig := config.GetFolderConfigFromEngine(s.engine, s.deps.ConfigResolver, s.deltaFileDir, s.engine.GetLogger())
	folderConfig.SetFeatureFlag(featureflag.SnykCodeConsistentIgnores, true)
	// Consistent ignores mode filters issues by the "show ignored issues" view option,
	// which defaults to off - without this, a later textDocument/diagnostic pull for an
	// issue that was just ignored would come back empty.
	types.SetUserFolder(s.engine.GetConfiguration(), s.deltaFileDir, types.SettingIssueViewIgnoredIssues, true)
}

// fetchIssueDescriptionHtml fetches the rendered issue details the way an editor's details
// view does, via the same workspace/executeCommand call server_smoke_test.go's
// fetchIssueDescriptionHtml uses.
func (s *bddSteps) fetchIssueDescriptionHtml(ctx context.Context, issueID string) (string, error) {
	rsp, err := s.loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.GenerateIssueDescriptionCommand,
		Arguments: []any{issueID},
	})
	if err != nil {
		return "", err
	}
	var htmlContent string
	if err := rsp.UnmarshalResult(&htmlContent); err != nil {
		return "", err
	}
	return htmlContent, nil
}

const createIgnoreDisabledButtonMarkup = `id="ignore-create" class="ignore-button secondary" disabled`

func (s *bddSteps) theIssueDetailsOfferAnEnabledCreateIgnoreButton() error {
	if s.issueDetailsErr != nil {
		return fmt.Errorf("generateIssueDescription call failed: %w", s.issueDetailsErr)
	}
	if !strings.Contains(s.issueDetailsHtml, `id="ignore-create"`) {
		return fmt.Errorf("expected an ignore-create button in the issue details, found none")
	}
	if strings.Contains(s.issueDetailsHtml, createIgnoreDisabledButtonMarkup) {
		return fmt.Errorf("expected the Create ignore button to be enabled")
	}
	return nil
}

// theDeveloperOpensTheIssueDetails saves the fixture file - aFolderThatIsNotAGitRepository
// already added the folder - and fetches the Code panel's rendered issue details the way
// an editor's details view does, without creating an ignore.
func (s *bddSteps) theDeveloperOpensTheIssueDetails(ctx context.Context) error {
	didSaveParams := sglsp.DidSaveTextDocumentParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(s.deltaFilePath)},
	}
	if _, err := s.loc.Client.Call(ctx, textDocumentDidSaveOperation, didSaveParams); err != nil {
		return fmt.Errorf("didSave call failed: %w", err)
	}
	diagnostics, found := s.awaitPublishedDiagnostics(s.deltaFilePath)
	if !found || len(diagnostics) == 0 {
		return fmt.Errorf("expected the scan to publish diagnostics for %s, got none", s.deltaFilePath)
	}
	issueID := diagnostics[0].Data.Id
	if issueID == "" {
		return fmt.Errorf("expected the scanned issue's diagnostic to carry a non-empty id, got none")
	}

	s.enableConsistentIgnoresForFolder()
	s.scenarioT.Cleanup(code.ResetHTMLRenderer)
	s.issueDetailsHtml, s.issueDetailsErr = s.fetchIssueDescriptionHtml(ctx, issueID)
	return nil
}

func (s *bddSteps) theIssueDetailsOfferADisabledCreateIgnoreButtonWithExplanation() error {
	if s.issueDetailsErr != nil {
		return fmt.Errorf("generateIssueDescription call failed: %w", s.issueDetailsErr)
	}
	if !strings.Contains(s.issueDetailsHtml, `id="ignore-create"`) {
		return fmt.Errorf("expected an ignore-create button in the issue details, found none")
	}
	if !strings.Contains(s.issueDetailsHtml, createIgnoreDisabledButtonMarkup) {
		return fmt.Errorf("expected the Create ignore button to be disabled")
	}
	if !strings.Contains(s.issueDetailsHtml, folderconfig.RepoUrlUnavailableRemedy) {
		return fmt.Errorf("expected the issue details to explain: %q", folderconfig.RepoUrlUnavailableRemedy)
	}
	return nil
}

func (s *bddSteps) developerHasEstablishedBaselineForProduct(productName string) error {
	var p product.Product
	switch productName {
	case "Code":
		p = product.ProductCode
	case "Open Source":
		p = product.ProductOpenSource
	default:
		return fmt.Errorf("unknown product: %q", productName)
	}

	fileDir := types.FilePath(s.scenarioT.TempDir())
	filePath := types.FilePath(filepath.Join(string(fileDir), "app.go"))
	s.deltaFileDir = fileDir
	s.deltaFilePath = filePath

	if err := s.scanPersister.Init([]types.FilePath{fileDir}); err != nil {
		return err
	}

	knownIssue := &snyk.Issue{
		ID:               "known-issue",
		AffectedFilePath: filePath,
		Severity:         types.Medium,
		Product:          p,
		Message:          fmt.Sprintf("known %s issue", productName),
		AdditionalData:   snyk.CodeIssueData{Key: "key-known"},
	}
	return s.scanPersister.Add(fileDir, "baseline-1", []types.Issue{knownIssue}, p)
}

// developerSavesFileWithProductIssues puts each product's issue on its own file.
// documentDiagnosticCache is keyed by file path only and holds every product's
// issues for that path together (see updateGlobalCacheAndSeverityCounts), so two
// products scanning the very same path in sequence would overwrite each other's
// entries - an unrelated, pre-existing cache bug this scenario must not depend on.
func (s *bddSteps) developerSavesFileWithProductIssues(product1, product2 string) error {
	var p1, p2 product.Product
	switch product1 {
	case "Code":
		p1 = product.ProductCode
	case "Open Source":
		p1 = product.ProductOpenSource
	default:
		return fmt.Errorf("unknown product: %q", product1)
	}
	switch product2 {
	case "Code":
		p2 = product.ProductCode
	case "Open Source":
		p2 = product.ProductOpenSource
	default:
		return fmt.Errorf("unknown product: %q", product2)
	}

	filePath := s.deltaFilePath
	if filePath == "" {
		filePath = types.FilePath(filepath.Join(string(s.deltaFileDir), "app.go"))
	}

	ossFilePath := types.FilePath(filepath.Join(string(s.deltaFileDir), "package.json"))
	s.deltaOssFilePath = ossFilePath

	newIssue1 := &snyk.Issue{
		ID:               fmt.Sprintf("new-%s-issue", strings.ToLower(product1)),
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          p1,
		Message:          fmt.Sprintf("newly introduced %s issue", product1),
		AdditionalData:   snyk.CodeIssueData{Key: fmt.Sprintf("key-new-%s", strings.ToLower(product1))},
	}

	knownIssue := &snyk.Issue{
		ID:               "known-issue",
		AffectedFilePath: filePath,
		Severity:         types.Medium,
		Product:          p1,
		Message:          fmt.Sprintf("known %s issue", product1),
		AdditionalData:   snyk.CodeIssueData{Key: "key-known"},
	}

	newIssue2 := &snyk.Issue{
		ID:               fmt.Sprintf("new-%s-issue", strings.ToLower(product2)),
		AffectedFilePath: ossFilePath,
		Severity:         types.High,
		Product:          p2,
		Message:          fmt.Sprintf("issue from %s without a baseline", product2),
		AdditionalData:   snyk.OssIssueData{},
	}

	return s.runScanWithFakeScanner(&bddFakeScanner{scans: []types.ScanData{
		{Product: p1, Issues: []types.Issue{newIssue1, knownIssue}},
		{Product: p2, Issues: []types.Issue{newIssue2}},
	}})
}

func (s *bddSteps) editorNotifiedOfBothProductIssues(product1, product2 string) error {
	var filePath1 types.FilePath
	var filePath2 types.FilePath

	switch product1 {
	case "Code":
		filePath1 = s.deltaFilePath
	case "Open Source":
		filePath1 = s.deltaOssFilePath
	default:
		return fmt.Errorf("unknown product: %q", product1)
	}

	switch product2 {
	case "Code":
		filePath2 = s.deltaFilePath
	case "Open Source":
		filePath2 = s.deltaOssFilePath
	default:
		return fmt.Errorf("unknown product: %q", product2)
	}

	var diagnostics1, diagnostics2 []types.Diagnostic
	found := s.awaitCondition(func() bool {
		var ok bool
		diagnostics1, ok = s.findPublishedDiagnostics(filePath1)
		return ok && len(diagnostics1) >= 1
	})
	if !found {
		return fmt.Errorf("expected a publishDiagnostics notification for %s with a %s issue, got none", filePath1, product1)
	}

	found = s.awaitCondition(func() bool {
		var ok bool
		diagnostics2, ok = s.findPublishedDiagnostics(filePath2)
		return ok && len(diagnostics2) >= 1
	})
	if !found {
		return fmt.Errorf("expected a publishDiagnostics notification for %s with a %s issue, got none", filePath2, product2)
	}

	return nil
}

// createGitRepoForFix creates a minimal git repo in a temp dir so
// snyk.remediationAgent.fixFolder's git-repo-root and clean-worktree guards
// are satisfied. Returns the CANONICAL path (symlinks resolved) so it agrees
// with what git and the production code resolve.
func createGitRepoForFix(t *testing.T) (string, error) {
	t.Helper()
	dir := t.TempDir()
	if canonical, err := filepath.EvalSymlinks(dir); err == nil {
		dir = canonical
	}
	return dir, initCleanGitRepo(dir)
}

func initCleanGitRepo(dir string) error {
	run := func(args ...string) error {
		cmd := exec.Command("git", testsupport.GitUnsigned(args...)...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %v: %w (%s)", args, err, out)
		}
		return nil
	}
	for _, args := range [][]string{
		{"init"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
		{"config", "commit.gpgsign", "false"},
		{"config", "core.checkStat", "minimal"},
	} {
		if err := run(args...); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		return err
	}
	if err := run("add", "."); err != nil {
		return err
	}
	return run("commit", "-m", "init")
}

// Test_BDDSteps_PerScenarioCleanup proves setupServer's t.Cleanup fires once
// per scenario (via the sc.Before/sc.After t.Run bridge in beforeScenario/
// afterScenario), not once for the whole TestBDD run. It drives two
// scenarios' lifecycles directly against the real bddSteps/setupServer code
// path and asserts the first scenario's server connection is already closed
// before the second scenario starts.
func Test_BDDSteps_PerScenarioCleanup(t *testing.T) {
	s := newBDDSteps(t)
	ctx := context.Background()

	ctx, err := s.beforeScenario(ctx, &godog.Scenario{Name: "scenario one"})
	require.NoError(t, err)
	require.NoError(t, s.aRunningLanguageServer())
	firstClient := s.loc.Client

	_, err = s.afterScenario(ctx, &godog.Scenario{Name: "scenario one"}, nil)
	require.NoError(t, err)

	assert.True(t, firstClient.IsStopped(), "expected scenario one's server to be torn down before scenario two starts")

	ctx, err = s.beforeScenario(ctx, &godog.Scenario{Name: "scenario two"})
	require.NoError(t, err)
	require.NoError(t, s.aRunningLanguageServer())
	secondClient := s.loc.Client

	assert.False(t, secondClient.IsStopped(), "expected scenario two's own server to still be running, independently of scenario one's teardown")
	assert.NotSame(t, firstClient, secondClient)

	_, err = s.afterScenario(ctx, &godog.Scenario{Name: "scenario two"}, nil)
	require.NoError(t, err)

	assert.True(t, secondClient.IsStopped(), "expected scenario two's server to be torn down by its own After hook")
}

// Test_BDDSteps_ScenarioSubtestFailsOnStepErrorHelper is not a real test: it
// exists only so Test_BDDSteps_ScenarioSubtest_FailsOnStepError can run it in
// a subprocess and inspect its exit code/output. A real scenario subtest
// failure propagates to the Go test that spawned it (that's the whole point
// being verified), so it must happen in an isolated process rather than
// failing this package's own test run.
func Test_BDDSteps_ScenarioSubtestFailsOnStepErrorHelper(t *testing.T) {
	if os.Getenv("BDD_STEPS_HELPER_PROCESS") != "1" {
		t.Skip("only runs as a subprocess of Test_BDDSteps_ScenarioSubtest_FailsOnStepError")
	}
	s := newBDDSteps(t)
	ctx := context.Background()

	ctx, err := s.beforeScenario(ctx, &godog.Scenario{Name: "scenario with a failing step"})
	require.NoError(t, err)

	stepErr := s.runOnScenarioGoroutine(func() error { return fmt.Errorf("boom") })
	require.Error(t, stepErr)

	// afterScenario passes the step error through unchanged (godog's own
	// convention for reporting it to the suite) - that's not what's under
	// test here, so it's deliberately ignored.
	_, _ = s.afterScenario(ctx, &godog.Scenario{Name: "scenario with a failing step"}, stepErr)
}

// Test_BDDSteps_ScenarioSubtest_FailsOnStepError guards the false-PASS case
// described on runStep's comment.
func Test_BDDSteps_ScenarioSubtest_FailsOnStepError(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^Test_BDDSteps_ScenarioSubtestFailsOnStepErrorHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "BDD_STEPS_HELPER_PROCESS=1")
	out, err := cmd.CombinedOutput()

	assert.Error(t, err, "expected the helper process to exit non-zero because its scenario subtest failed:\n%s", out)
	assert.Contains(t, string(out), "--- FAIL: Test_BDDSteps_ScenarioSubtestFailsOnStepErrorHelper/scenario_with_a_failing_step")
}

// Test_BDDSteps_RunOnScenarioGoroutine_SurvivesGoexit guards the Goexit case
// described on runOnScenarioGoroutine, using a bare runtime.Goexit to stand
// in for t.Fatal.
func Test_BDDSteps_RunOnScenarioGoroutine_SurvivesGoexit(t *testing.T) {
	s := &bddSteps{
		stepFunc:   make(chan func() error),
		stepResult: make(chan error),
	}
	go func() {
		for fn := range s.stepFunc {
			s.runStep(fn)
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- s.runOnScenarioGoroutine(func() error {
			runtime.Goexit()
			return nil // unreachable
		})
	}()

	select {
	case err := <-done:
		assert.Error(t, err, "expected an error instead of the step's zero-value result once its goroutine exited via Goexit")
	case <-time.After(5 * time.Second):
		t.Fatal("runOnScenarioGoroutine hung after the step's own goroutine called runtime.Goexit (this is what t.Fatal does internally) - it must report an error instead")
	}
}

// Test_BDDSteps_RunOnScenarioGoroutine_SurvivesPanic guards against a genuine
// panic() in a step body (or something it calls) crashing the whole TestBDD
// process instead of failing just that one scenario.
func Test_BDDSteps_RunOnScenarioGoroutine_SurvivesPanic(t *testing.T) {
	s := &bddSteps{
		stepFunc:   make(chan func() error),
		stepResult: make(chan error),
	}
	go func() {
		for fn := range s.stepFunc {
			s.runStep(fn)
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- s.runOnScenarioGoroutine(func() error {
			panic("boom")
		})
	}()

	select {
	case err := <-done:
		assert.Error(t, err, "expected an error instead of a crashed test binary once the step panicked")
		assert.Contains(t, err.Error(), "boom")
	case <-time.After(5 * time.Second):
		t.Fatal("runOnScenarioGoroutine hung after the step's own goroutine panicked - it must report an error instead")
	}
}

// Test_BDDSteps_RunOnScenarioGoroutine_ReturnsPromptlyWhenScenarioAlreadyDied
// guards against a hang when the scenario goroutine spawned in beforeScenario
// dies (e.g. panics during s.t.Run's own setup) before it ever reaches the
// select loop that reads s.stepFunc: without an escape hatch on scenarioDied,
// runOnScenarioGoroutine's unbuffered send would block forever.
func Test_BDDSteps_RunOnScenarioGoroutine_ReturnsPromptlyWhenScenarioAlreadyDied(t *testing.T) {
	s := &bddSteps{
		scenarioDied: make(chan struct{}),
		stepFunc:     make(chan func() error),
		stepResult:   make(chan error),
	}
	close(s.scenarioDied)

	done := make(chan error, 1)
	go func() {
		done <- s.runOnScenarioGoroutine(func() error { return nil })
	}()

	select {
	case err := <-done:
		assert.Error(t, err, "expected an error instead of a hang once the scenario goroutine had already died")
	case <-time.After(5 * time.Second):
		t.Fatal("runOnScenarioGoroutine hung after the scenario goroutine had already died before reading the step")
	}
}

// Test_BDDSteps_RunStep_PanicIncludesStackTrace guards against the panic
// recovery in runStep discarding the stack trace Go would otherwise print
// for an unrecovered panic, which makes real panics hard to diagnose.
func Test_BDDSteps_RunStep_PanicIncludesStackTrace(t *testing.T) {
	s := &bddSteps{
		stepFunc:   make(chan func() error),
		stepResult: make(chan error),
	}
	go func() {
		for fn := range s.stepFunc {
			s.runStep(fn)
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- s.runOnScenarioGoroutine(func() error {
			panic("boom")
		})
	}()

	select {
	case err := <-done:
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "goroutine", "expected the panic error to include a stack trace")
	case <-time.After(5 * time.Second):
		t.Fatal("runOnScenarioGoroutine hung after the step's own goroutine panicked")
	}
}

// Test_BDDSteps_RunOnScenarioGoroutine_ReturnsStepResult proves the goroutine
// bridge passes through the step's return value unchanged on the normal path.
func Test_BDDSteps_RunOnScenarioGoroutine_ReturnsStepResult(t *testing.T) {
	s := &bddSteps{
		stepFunc:   make(chan func() error),
		stepResult: make(chan error),
	}
	go func() {
		for fn := range s.stepFunc {
			s.runStep(fn)
		}
	}()

	wantErr := fmt.Errorf("boom")
	err := s.runOnScenarioGoroutine(func() error { return wantErr })
	assert.Equal(t, wantErr, err)

	err = s.runOnScenarioGoroutine(func() error { return nil })
	assert.NoError(t, err)
}

func newCodeOnlyScanStateAggregator(t *testing.T) (workflow.Engine, scanstates.Aggregator) {
	t.Helper()
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	types.SetGlobalUser(conf, types.SettingSnykCodeEnabled, true)
	types.SetGlobalUser(conf, types.SettingSnykOssEnabled, false)
	types.SetGlobalUser(conf, types.SettingSnykIacEnabled, false)
	types.SetGlobalUser(conf, types.SettingSnykSecretsEnabled, false)
	return engine, scanstates.NewScanStateAggregator(conf, engine.GetLogger(), &scanstates.NoopEmitter{}, testutil.DefaultConfigResolver(engine), engine)
}

func newCodeScanNotStartedAggregator(t *testing.T, folderPath types.FilePath) scanstates.Aggregator {
	t.Helper()
	engine, agg := newCodeOnlyScanStateAggregator(t)
	// Without a folder organization, every poll resolves the global one, which makes the test several times slower.
	types.SetAutoDeterminedOrg(engine.GetConfiguration(), folderPath, "test-org")
	agg.Init([]types.FilePath{folderPath})
	return agg
}

func newCodeScanInProgressAggregator(t *testing.T, folderPath types.FilePath) scanstates.Aggregator {
	t.Helper()
	agg := newCodeScanNotStartedAggregator(t, folderPath)
	agg.SetScanInProgress(folderPath, product.ProductCode, false)
	return agg
}

func Test_BDDSteps_AwaitPublishedDiagnostics(t *testing.T) {
	// Two sequential polling loops can each overshoot their boundary by up to one poll tick.
	const tolerance = 2 * bddPollInterval
	publishedDiagnostics := []types.Diagnostic{{Code: "test-issue"}}

	tests := []struct {
		name                string
		newAggregator       func(t *testing.T, folderPath types.FilePath) scanstates.Aggregator
		wantInitialFinished bool
		publishAfter        time.Duration
		finishScanAfter     time.Duration
		scanErr             error
		wantFound           bool
		wantDiagnostics     []types.Diagnostic
		wantElapsed         time.Duration
	}{
		{
			name:                "returns diagnostics published at 10s while scan stays in progress",
			newAggregator:       newCodeScanInProgressAggregator,
			wantInitialFinished: false,
			publishAfter:        10 * time.Second,
			wantFound:           true,
			wantDiagnostics:     publishedDiagnostics,
			wantElapsed:         10 * time.Second,
		},
		{
			name: "returns diagnostics published within delivery limit after NotStarted scan finishes",
			// didSave launches the scan asynchronously, so the wait can start while the folder is still NotStarted.
			newAggregator:       newCodeScanNotStartedAggregator,
			wantInitialFinished: false,
			finishScanAfter:     6 * time.Second,
			publishAfter:        8 * time.Second,
			wantFound:           true,
			wantDiagnostics:     publishedDiagnostics,
			wantElapsed:         8 * time.Second,
		},
		{
			name:                "times out at delivery limit after scan succeeds without diagnostics",
			newAggregator:       newCodeScanInProgressAggregator,
			wantInitialFinished: false,
			finishScanAfter:     2 * time.Second,
			wantFound:           false,
			wantElapsed:         2*time.Second + bddAwaitTimeout,
		},
		{
			name:                "times out at delivery limit after scan fails without diagnostics",
			newAggregator:       newCodeScanInProgressAggregator,
			wantInitialFinished: false,
			finishScanAfter:     2 * time.Second,
			scanErr:             errors.New("scan failed"),
			wantFound:           false,
			wantElapsed:         2*time.Second + bddAwaitTimeout,
		},
		{
			name: "times out at delivery limit when scan is already finished without diagnostics",
			// Without Init, the real aggregator has no entries and reads as already finished (like synchronous fake-scanner scenarios).
			newAggregator: func(t *testing.T, _ types.FilePath) scanstates.Aggregator {
				t.Helper()
				_, agg := newCodeOnlyScanStateAggregator(t)
				return agg
			},
			wantInitialFinished: true,
			wantFound:           false,
			wantElapsed:         bddAwaitTimeout,
		},
		{
			name:                "times out at scan timeout without adding delivery limit when scan never finishes",
			newAggregator:       newCodeScanInProgressAggregator,
			wantInitialFinished: false,
			wantFound:           false,
			wantElapsed:         bddScanTimeout,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			folderPath := types.FilePath(t.TempDir())
			filePath := types.FilePath(filepath.Join(string(folderPath), "app.go"))

			agg := tc.newAggregator(t, folderPath)
			s := &bddSteps{
				jsonRPCRecorder:     &testsupport.JsonRPCRecorder{},
				scanStateAggregator: agg,
			}
			require.Equal(t, tc.wantInitialFinished, s.workingDirectoryScansFinished())

			synctest.Test(t, func(t *testing.T) {
				if tc.publishAfter > 0 {
					notification := buildDiagnosticsNotification(t, filePath, publishedDiagnostics)
					timer := time.AfterFunc(tc.publishAfter, func() {
						s.jsonRPCRecorder.Record(notification)
					})
					defer timer.Stop()
				}
				if tc.finishScanAfter > 0 {
					timer := time.AfterFunc(tc.finishScanAfter, func() {
						agg.SetScanDone(folderPath, product.ProductCode, false, tc.scanErr)
					})
					defer timer.Stop()
				}

				start := time.Now()
				diagnostics, found := s.awaitPublishedDiagnostics(filePath)
				elapsed := time.Since(start)

				wantFinalFinished := tc.wantInitialFinished || tc.finishScanAfter > 0
				assert.Equal(t, tc.wantFound, found)
				assert.Equal(t, tc.wantDiagnostics, diagnostics)
				assert.Equal(t, wantFinalFinished, s.workingDirectoryScansFinished())
				assert.GreaterOrEqual(t, elapsed, tc.wantElapsed, "elapsed=%v", elapsed)
				assert.LessOrEqual(t, elapsed, tc.wantElapsed+tolerance, "elapsed=%v", elapsed)
			})
		})
	}
}

func (s *bddSteps) aWorkspaceFolderWithExclusionRules() error {
	dir := s.scenarioT.TempDir()
	files := map[string]string{
		"main.go":               "package main\nfunc main() {}\n",
		"snyk_excluded.go":      "package main\nfunc snykExcluded() {}\n",
		"dcignore_excluded.go":  "package main\nfunc dcignoreExcluded() {}\n",
		"gitignore_excluded.go": "package main\nfunc gitignoreExcluded() {}\n",
		".snyk":                 "version: v1.25.0\nexclude:\n  code:\n    - snyk_excluded.go\n",
		".dcignore":             "dcignore_excluded.go\n",
		".gitignore":            "gitignore_excluded.go\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return fmt.Errorf("failed to write %s: %w", name, err)
		}
	}
	s.excludeFolderPath = types.FilePath(dir)
	return nil
}

func (s *bddSteps) setOrgLocalFileExcludes(enabled bool) error {
	s.dotSnykFileExcludesEnabled = enabled
	return nil
}

func (s *bddSteps) aSnykCodeScanRunsOnTheFolder(ctx context.Context) error {
	if err := s.ensureLspInitialized(ctx); err != nil {
		return err
	}

	conf := s.engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykOssEnabled), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykIacEnabled), false)

	s.scanStateAggregator.Init([]types.FilePath{s.excludeFolderPath})
	addFolderToWorkspace(s.scenarioT, s.engine, s.deps, s.excludeFolderPath)

	enabled := s.dotSnykFileExcludesEnabled
	types.SetSastSettings(conf, s.excludeFolderPath, &sast_contract.SastResponse{
		SastEnabled:                true,
		DotSnykFileExcludesEnabled: &enabled,
	})
	folderConfig := config.GetFolderConfigFromEngine(s.engine, s.deps.ConfigResolver, s.excludeFolderPath, s.engine.GetLogger())
	folderConfig.SetFeatureFlag(gafUtils.FF_GITIGNORE_RESPECT_TRACKED_FILES, true)

	if _, err := s.loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command: types.WorkspaceScanCommand,
	}); err != nil {
		return fmt.Errorf("workspace scan command failed: %w", err)
	}

	if !s.awaitConditionFor(bddScanTimeout, s.workingDirectoryScansFinished) {
		return fmt.Errorf("timed out waiting for workspace scan of %s to finish", s.excludeFolderPath)
	}

	rsp, err := s.loc.Client.Call(ctx, "workspace/diagnostic", types.WorkspaceDiagnosticParams{})
	if err != nil {
		return fmt.Errorf("workspace/diagnostic call failed: %w", err)
	}
	var report types.WorkspaceDiagnosticReport
	if err := rsp.UnmarshalResult(&report); err != nil {
		return fmt.Errorf("unmarshalling workspace/diagnostic result failed: %w", err)
	}

	scannedFiles := make(map[string]bool)
	for _, item := range report.Items {
		if len(item.Items) == 0 {
			continue
		}
		rel, err := filepath.Rel(string(s.excludeFolderPath), string(uri.PathFromUri(item.URI)))
		if err != nil {
			continue
		}
		scannedFiles[filepath.ToSlash(rel)] = true
	}
	s.capturedCodeScanRelFileSet = scannedFiles
	return nil
}

func (s *bddSteps) theScanIncludesDotSnykAndDcignoreFiles() error {
	for _, want := range []string{"main.go", "snyk_excluded.go", "dcignore_excluded.go"} {
		if !s.capturedCodeScanRelFileSet[want] {
			return fmt.Errorf("expected %s to be included in scanned files, got %v", want, s.capturedCodeScanRelFileSet)
		}
	}
	return nil
}

func (s *bddSteps) theScanExcludesGitignoreFiles() error {
	if s.capturedCodeScanRelFileSet["gitignore_excluded.go"] {
		return fmt.Errorf("expected gitignore_excluded.go to be excluded from scanned files, got %v", s.capturedCodeScanRelFileSet)
	}
	return nil
}

func (s *bddSteps) theScanExcludesAllRuleMatchedFiles() error {
	if !s.capturedCodeScanRelFileSet["main.go"] {
		return fmt.Errorf("expected main.go to be included in scanned files, got %v", s.capturedCodeScanRelFileSet)
	}
	for _, excluded := range []string{"snyk_excluded.go", "dcignore_excluded.go", "gitignore_excluded.go"} {
		if s.capturedCodeScanRelFileSet[excluded] {
			return fmt.Errorf("expected %s to be excluded from scanned files, got %v", excluded, s.capturedCodeScanRelFileSet)
		}
	}
	return nil
}
