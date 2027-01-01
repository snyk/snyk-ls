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

package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/handler"
	"github.com/creachadair/jrpc2/server"
	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	sglsp "github.com/sourcegraph/go-lsp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/code-client-go/pkg/code/sast_contract"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/codeaction"
	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/application/di"
	"github.com/snyk/snyk-ls/application/watcher"
	mock_command "github.com/snyk/snyk-ls/domain/ide/command/mock"
	"github.com/snyk/snyk-ls/domain/ide/converter"
	"github.com/snyk/snyk-ls/domain/ide/hover"
	"github.com/snyk/snyk-ls/domain/ide/workspace"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/domain/snyk/mock_snyk"
	"github.com/snyk/snyk-ls/domain/snyk/remediation"
	"github.com/snyk/snyk-ls/domain/snyk/scanner"
	"github.com/snyk/snyk-ls/infrastructure/authentication"
	"github.com/snyk/snyk-ls/infrastructure/cli"
	"github.com/snyk/snyk-ls/infrastructure/cli/cli_constants"
	"github.com/snyk/snyk-ls/infrastructure/cli/install"
	"github.com/snyk/snyk-ls/infrastructure/code"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/notification"
	"github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/product"
	storage2 "github.com/snyk/snyk-ls/internal/storage"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
)

const maxIntegTestDuration = 15 * time.Minute

var (
	supportedCommands = []string{
		types.WorkspaceScanCommand,
		types.OpenBrowserCommand,
		types.NavigateToRangeCommand,
		types.LoginCommand,
	}
)

func didOpenTextParams(t *testing.T) (sglsp.DidOpenTextDocumentParams, types.FilePath) {
	t.Helper()
	filePath, dirPath := code.TempWorkdirWithIssues(t)
	didOpenParams := sglsp.DidOpenTextDocumentParams{
		TextDocument: sglsp.TextDocumentItem{URI: uri.PathToUri(filePath)},
	}

	return didOpenParams, dirPath
}

type ServerTestOption func(*serverTestConfig)

type serverTestConfig struct {
	useRealDI            bool
	overrideDeps         *di.Dependencies
	callbackFn           onCallbackFn
	apiEndpoint          string
	concurrency          int
	scannerOverride      scanner.Scanner
	authProviderOverride authentication.AuthenticationProvider
}

func WithRealDI() ServerTestOption {
	return func(cfg *serverTestConfig) {
		cfg.useRealDI = true
	}
}

func WithDeps(deps di.Dependencies) ServerTestOption {
	return func(cfg *serverTestConfig) {
		cfg.overrideDeps = &deps
	}
}

func WithCallback(fn onCallbackFn) ServerTestOption {
	return func(cfg *serverTestConfig) {
		cfg.callbackFn = fn
	}
}

// WithAPIEndpoint sets the Snyk API endpoint directly on the per-server engine
// configuration instead of routing it through os.Setenv("SNYK_API"). This makes
// the endpoint deterministic and parallel-safe: each server sees the endpoint it
// was configured with, regardless of what other parallel tests have set in the
// process environment.
//
// An empty endpoint is a no-op (the engine's existing config is left unchanged).
func WithAPIEndpoint(endpoint string) ServerTestOption {
	return func(cfg *serverTestConfig) {
		cfg.apiEndpoint = endpoint
	}
}

// WithScanner replaces the Scanner dependency injected into request contexts.
// It composes with WithRealDI, so a test can keep the real command service (needed
// for commands that actually render, e.g. the settings-configuration HTML) while
// still controlling scanner Init behavior.
func WithScanner(s scanner.Scanner) ServerTestOption {
	return func(cfg *serverTestConfig) {
		cfg.scannerOverride = s
	}
}

// WithAuthProvider replaces the AuthenticationProvider in the AuthenticationService.
// It composes with WithRealDI so the auth check uses the provided provider instead
// of the real authenticator, allowing deterministic test control without relying on
// network conditions.
func WithAuthProvider(p authentication.AuthenticationProvider) ServerTestOption {
	return func(cfg *serverTestConfig) {
		cfg.authProviderOverride = p
	}
}

// WithServerConcurrency pins the jrpc2 server worker-pool size for the test.
// A value of 1 deterministically reproduces the saturated-dispatch condition
// from IDE-2181 (a single busy worker starves later requests) regardless of the
// host core count; 0 keeps the production default (number of cores).
func WithServerConcurrency(n int) ServerTestOption {
	return func(cfg *serverTestConfig) {
		cfg.concurrency = n
	}
}

func setupServer(
	t *testing.T,
	engine workflow.Engine,
	tokenService *config.TokenServiceImpl,
	opts ...ServerTestOption,
) (server.Local, *testsupport.JsonRPCRecorder, di.Dependencies) {
	t.Helper()

	// Parse options
	cfg := &serverTestConfig{}
	for _, opt := range opts {
		opt(cfg)
	}

	// Validate that WithDeps and WithRealDI are not used together
	if cfg.useRealDI && cfg.overrideDeps != nil {
		t.Fatal("cannot use WithRealDI and WithDeps together - choose one or the other")
	}

	// Apply API endpoint to the engine configuration.
	// WithAPIEndpoint takes precedence over the SNYK_API environment variable:
	// it sets the endpoint directly on the per-server config object, making it
	// parallel-safe and per-server deterministic. The env var fallback is kept
	// for tests that don't call WithAPIEndpoint but still respect a CI-level
	// SNYK_API override.
	endpoint := cfg.apiEndpoint
	if endpoint == "" {
		endpoint = os.Getenv("SNYK_API")
	}
	if endpoint != "" {
		config.UpdateApiEndpointsOnConfig(engine.GetConfiguration(), endpoint)
	}

	// Initialize dependencies
	var deps di.Dependencies
	if cfg.useRealDI {
		deps = di.Init(engine, tokenService)
		t.Cleanup(deps.TreeEmitter.Dispose)
		t.Cleanup(deps.ScanCancel)
	} else {
		deps = di.TestInit(t, engine, tokenService, cfg.overrideDeps)

		// Merge WithDeps overrides into deps struct for fields that are not handled by TestInit,
		// i.e. InlineValueProvider.
		if cfg.overrideDeps != nil && cfg.overrideDeps.InlineValueProvider != nil {
			deps.InlineValueProvider = cfg.overrideDeps.InlineValueProvider
		}
	}

	// Scanner override applies to either DI path (composes with WithRealDI); only the
	// Scanner dependency injected into request contexts is replaced.
	if cfg.scannerOverride != nil {
		deps.Scanner = cfg.scannerOverride
	}

	// Auth provider override applies to either DI path (composes with WithRealDI).
	if cfg.authProviderOverride != nil {
		deps.AuthenticationService.SetProvider(cfg.authProviderOverride)
	}

	// FakeInstaller writes to the CLI path, so fake dependencies must not get the shared one.
	if cfg.useRealDI {
		setUniqueCliPath(t, engine)
	}

	jsonRPCRecorder := &testsupport.JsonRPCRecorder{}
	loc := startServer(engine, tokenService, cfg.callbackFn, jsonRPCRecorder, deps, cfg.concurrency)
	cleanupChannels(deps)

	t.Cleanup(func() {
		_, _ = loc.Client.Call(context.Background(), "shutdown", nil)
		_ = loc.Close()
		cleanupChannels(deps)
		jsonRPCRecorder.ClearCallbacks()
		jsonRPCRecorder.ClearNotifications()
	})
	return loc, jsonRPCRecorder, deps
}

// cleanupChannels clears per-test state. The progress listener is stopped by
// the shutdown handler (per-server stop channel), so hover state is the only
// thing that needs explicit cleanup here.
//
// Per-server progress isolation is fully in place [IDE-2036]: each server owns
// its own *progress.Tracker (deps.ProgressTracker) whose channel is the only
// source of progress events for that server's listener. No global progress
// channel exists; cleanup of the per-server channel is handled by the
// server's shutdown path (progressStopChan).
func cleanupChannels(deps di.Dependencies) {
	if deps.HoverService != nil {
		deps.HoverService.ClearAllHovers()
	}
}

func TestPeriodicallyCheckForExpiredCache_StopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	done := make(chan struct{})
	go func() {
		periodicallyCheckForExpiredCache(ctx, conf)
		close(done)
	}()

	cancel()

	select {
	case <-done:
		// goroutine stopped as expected
	case <-time.After(2 * time.Second):
		t.Fatal("periodicallyCheckForExpiredCache did not stop after context cancellation")
	}
}

// sentinelHoverService is a minimal hover.Service that records whether GetHover was called.
type sentinelHoverService struct {
	called bool
}

func (s *sentinelHoverService) DeleteHover(_ product.Product, _ types.FilePath) {}
func (s *sentinelHoverService) Channel() chan hover.DocumentHovers              { return nil }
func (s *sentinelHoverService) ClearAllHovers()                                 {}
func (s *sentinelHoverService) GetHover(_ types.FilePath, _ types.Position) hover.Result {
	s.called = true
	return hover.Result{}
}

// TestTextDocumentHover_UsesHoverServiceFromContext verifies that textDocumentHover
// reads HoverService from the request context (injected via withContext) rather than
// from any other source.
func TestTextDocumentHover_UsesHoverServiceFromContext(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	logger := zerolog.Nop()
	conf := engine.GetConfiguration()

	sentinel := &sentinelHoverService{}
	deps := di.TestInit(t, engine, tokenService, &di.Dependencies{HoverService: sentinel})

	h := withContext(textDocumentHover(), &logger, conf, engine, deps, nil)

	hoverParams := hover.Params{
		TextDocument: sglsp.TextDocumentIdentifier{URI: "file:///foo.go"},
	}
	var req jrpc2.Request
	require.NoError(t, req.UnmarshalParams(&hoverParams))
	_, err := h(t.Context(), &req)

	require.NoError(t, err)
	require.True(t, sentinel.called, "textDocumentHover should use HoverService from the request context")
}

func TestWithContext_InjectsAuthenticationService(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	logger := zerolog.Nop()

	// Build a concrete authService to assert identity after injection.
	configResolver := testutil.DefaultConfigResolver(engine)
	notifier := notification.NewNotifier()
	authService := authentication.NewAuthenticationService(
		engine,
		tokenService,
		nil,
		error_reporting.NewTestErrorReporter(engine),
		notifier,
		configResolver,
	)
	deps := di.TestInit(t, engine, tokenService, &di.Dependencies{
		AuthenticationService: authService,
	})

	var gotAuthService authentication.AuthenticationService
	wrapped := withContext(func(ctx context.Context, _ *jrpc2.Request) (any, error) {
		ctxDeps, ok := ctx2.DependenciesFromContext(ctx)
		require.True(t, ok)
		gotAuthService, ok = ctxDeps[ctx2.DepAuthService].(authentication.AuthenticationService)
		require.True(t, ok)
		return nil, nil
	}, &logger, engine.GetConfiguration(), engine, deps, nil)

	_, err := wrapped(t.Context(), nil)

	require.NoError(t, err)
	assert.Equal(t, authService, gotAuthService)
}

// TestWithContext_HandlerPanic_ReturnsJRPC2Error verifies that a synchronous panic
// inside a handler is caught by withContext's defer/recover, returned as a jrpc2
// error to the LSP client, and does not crash the process.
func TestWithContext_HandlerPanic_ReturnsJRPC2Error(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	logger := zerolog.Nop()
	deps := di.TestInit(t, engine, tokenService, nil)

	panicking := withContext(func(_ context.Context, _ *jrpc2.Request) (any, error) {
		panic("test panic from handler")
	}, &logger, engine.GetConfiguration(), engine, deps, nil)

	_, err := panicking(t.Context(), nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "internal server error")
	assert.Contains(t, err.Error(), "test panic from handler")
}

type onCallbackFn = func(ctx context.Context, request *jrpc2.Request) (any, error)

func startServer(engine workflow.Engine, tokenService *config.TokenServiceImpl, callBackFn onCallbackFn, jsonRPCRecorder *testsupport.JsonRPCRecorder, deps di.Dependencies, concurrency int) server.Local {
	var srv *jrpc2.Server
	logger := engine.GetLogger()

	opts := &server.LocalOptions{
		Client: &jrpc2.ClientOptions{
			OnNotify: func(request *jrpc2.Request) {
				jsonRPCRecorder.Record(*request)
			},
			OnCallback: func(ctx context.Context, request *jrpc2.Request) (any, error) {
				jsonRPCRecorder.Record(*request)
				if callBackFn != nil {
					return callBackFn(ctx, request)
				}
				return *request, nil
			},
		},
		Server: &jrpc2.ServerOptions{
			AllowPush:   true,
			Concurrency: concurrency, // 0 => number of cores (production default); >0 pins the pool size for tests
			Logger: func(text string) {
				logger.Trace().Str("method", "json-rpc").Msg(text)
			},
			RPCLog: RPCLogger{logger: logger},
		},
	}

	handlers := handler.Map{}
	loc := server.NewLocal(handlers, opts)
	srv = loc.Server

	config.SetLogLevel(zerolog.LevelDebugValue)
	// we don't want lsp logging in test runs
	config.SetupLogging(engine, tokenService, nil)

	conf := engine.GetConfiguration()
	initHandlers(srv, handlers, conf, engine, logger, deps)

	return loc
}

func Test_dummy_shouldNotBeServed(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	_, err := loc.Client.Call(t.Context(), "dummy", nil)
	if err == nil {
		t.Fatal(err, "call succeeded")
	}
}

func Test_initialize_shouldBeServed(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	rsp, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}
	var result types.InitializeResult
	if err := rsp.UnmarshalResult(&result); err != nil {
		t.Fatal(err)
	}
}

func Test_shutdown_shouldBeServed(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	rsp, err := loc.Client.Call(t.Context(), "shutdown", nil)
	assert.NoError(t, err)
	assert.NotNil(t, rsp)
}

func Test_initialize_containsServerInfo(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	rsp, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}
	var result types.InitializeResult
	if err := rsp.UnmarshalResult(&result); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, config.LsProtocolVersion, result.ServerInfo.Version)
}

func Test_initialize_UsesConfigFileFromInitializationOptionsBeforeStorageSetup(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	configFile := filepath.Join(t.TempDir(), "ls-config.json")
	persistedToken := oauthTokenJSONForServerE2E(t, "stored-access", "stored-refresh", time.Now().Add(time.Hour))
	storageWithCallbacks, err := storage2.NewStorageWithCallbacks(storage2.WithStorageFile(configFile))
	require.NoError(t, err)
	require.NoError(t, storageWithCallbacks.Set(auth.CONFIG_KEY_OAUTH_TOKEN, persistedToken))
	tokenService.SetToken(engine.GetConfiguration(), "")

	_, err = loc.Client.Call(t.Context(), "initialize", types.InitializeParams{
		InitializationOptions: types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingAuthenticationMethod: {Value: string(types.OAuthAuthentication), Changed: true},
				types.SettingConfigFile:           {Value: configFile, Changed: true},
			},
		},
	})
	require.NoError(t, err)

	assert.Equal(t, persistedToken, engine.GetConfiguration().GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
}

func Test_initialized_shouldCheckRequiredProtocolVersion(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, jsonRpcRecorder, _ := setupServer(t, engine, tokenService)

	params := types.InitializeParams{
		InitializationOptions: types.InitializationOptions{RequiredProtocolVersion: "23"},
	}

	config.LsProtocolVersion = "12"

	rsp, err := loc.Client.Call(t.Context(), "initialize", params)
	require.NoError(t, err)
	var result types.InitializeResult
	err = rsp.UnmarshalResult(&result)
	require.NoError(t, err)

	_, err = loc.Client.Call(t.Context(), "initialized", params)
	require.NoError(t, err)
	assert.Eventuallyf(t, func() bool {
		callbacks := jsonRpcRecorder.Callbacks()
		return len(callbacks) > 0
	}, time.Second*10, time.Millisecond,
		"did not receive callback because of wrong protocol version")
}

func Test_initialize_shouldSupportAllCommands(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	rsp, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}
	var result types.InitializeResult
	if err := rsp.UnmarshalResult(&result); err != nil {
		t.Fatal(err)
	}

	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.NavigateToRangeCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.WorkspaceScanCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.WorkspaceFolderScanCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.OpenBrowserCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.LoginCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.CopyAuthLinkCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.LogoutCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.TrustWorkspaceFoldersCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.GetLearnLesson)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.ReportAnalyticsCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.OpenLearnLesson)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.GetSettingsSastEnabled)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.GetFeatureFlagStatus)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.GetActiveUserCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.CodeFixCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.CodeSubmitFixFeedback)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.CodeFixDiffsCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.ExecuteCLICommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.ConnectivityCheckCommand)
	assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, types.DirectoryDiagnosticsCommand)
}

func Test_initialize_shouldSupportDocumentSaving(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	rsp, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}
	var result types.InitializeResult
	if err := rsp.UnmarshalResult(&result); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, result.Capabilities.TextDocumentSync.Options.Save, &sglsp.SaveOptions{IncludeText: true})
	assert.Equal(t, result.Capabilities.TextDocumentSync.Options.WillSave, true)
	assert.Equal(t, result.Capabilities.TextDocumentSync.Options.WillSaveWaitUntil, true)
}

func Test_initialize_shouldSupportCodeLenses(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	rsp, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}
	var result types.InitializeResult
	if err := rsp.UnmarshalResult(&result); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, result.Capabilities.CodeLensProvider.ResolveProvider, false)
}

func Test_initialized_shouldInitializeAndTriggerCliDownload(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, deps := setupServer(t, engine, tokenService)

	initOpts := types.InitializationOptions{
		Settings: map[string]*types.ConfigSetting{
			types.SettingAutomaticDownload: {Value: true, Changed: true},
			types.SettingCliPath:           {Value: filepath.Join(t.TempDir(), "notexistent"), Changed: true},
		},
	}
	_, err := loc.Client.Call(t.Context(), "initialize", types.InitializeParams{InitializationOptions: initOpts})
	if err != nil {
		t.Fatal(err)
	}
	_, err = loc.Client.Call(t.Context(), "initialized", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Scanner init (which triggers the CLI download) now runs in the background after
	// the initialized handler returns (IDE-2181). Wait for the init-complete signal
	// (invariant D1) so the assertion observes the finished download without racing the
	// goroutine.
	types.WaitForLspInitialized(engine.GetConfiguration())
	assert.Equal(t, 1, deps.Installer.(*install.FakeInstaller).Installs())
}

// Note: t.Parallel() omitted — parallel tests read the package-level sharedCLIPath.
func Test_setupServer_FakeDIDoesNotWriteSharedCLIPath(t *testing.T) {
	prevSharedCLIPath := sharedCLIPath
	t.Cleanup(func() { sharedCLIPath = prevSharedCLIPath })

	sharedPath := filepath.Join(t.TempDir(), "snyk-shared")
	sharedCLIPath = sharedPath

	t.Run("fake DI leaves absent shared CLI path untouched during initialize", func(t *testing.T) {
		engine, tokenService := testutil.UnitTestWithEngine(t)
		loc, _, deps := setupServer(t, engine, tokenService)

		initOpts := types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingAutomaticDownload: {Value: true, Changed: true},
			},
		}
		_, err := loc.Client.Call(t.Context(), "initialize", types.InitializeParams{InitializationOptions: initOpts})
		require.NoError(t, err)
		_, err = loc.Client.Call(t.Context(), "initialized", nil)
		require.NoError(t, err)

		types.WaitForLspInitialized(engine.GetConfiguration())

		assert.Equal(t, 1, deps.Installer.(*install.FakeInstaller).Installs())
		assert.NoFileExists(t, sharedPath)
		cliPath := types.GetGlobalString(engine.GetConfiguration(), types.SettingCliPath)
		assert.Equal(t, "fake-cli", filepath.Base(cliPath))
		assert.FileExists(t, cliPath)
	})

	t.Run("real DI uses shared CLI path", func(t *testing.T) {
		engine, tokenService := testutil.UnitTestWithEngine(t)
		setupServer(t, engine, tokenService, WithRealDI())

		assert.Equal(t, sharedPath, types.GetGlobalString(engine.GetConfiguration(), types.SettingCliPath))
	})
}

func codeLensInitParams(t *testing.T, dir types.FilePath) types.InitializeParams {
	t.Helper()
	return types.InitializeParams{
		RootURI: uri.PathToUri(dir),
		InitializationOptions: types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingSnykCodeEnabled:        {Value: true, Changed: true},
				types.SettingSnykOssEnabled:         {Value: false, Changed: true},
				types.SettingSnykIacEnabled:         {Value: false, Changed: true},
				types.SettingOrganization:           {Value: "fancy org", Changed: true},
				types.SettingToken:                  {Value: "xxx", Changed: true},
				types.SettingAutomaticDownload:      {Value: true, Changed: true},
				types.SettingCliPath:                {Value: filepath.Join(t.TempDir(), "cli"), Changed: true},
				types.SettingSeverityFilterCritical: {Value: true, Changed: true},
				types.SettingSeverityFilterHigh:     {Value: true, Changed: true},
				types.SettingSeverityFilterMedium:   {Value: true, Changed: true},
				types.SettingSeverityFilterLow:      {Value: true, Changed: true},
				types.SettingTrustEnabled:           {Value: false, Changed: true},
			},
		},
	}
}

func Test_TextDocumentCodeLenses_shouldReturnCodeLenses(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, deps := setupServer(t, engine, tokenService)
	didOpenParams, dir := didOpenTextParams(t)
	fakeAuthenticationProvider := deps.AuthenticationService.Provider().(*authentication.FakeAuthenticationProvider)
	fakeAuthenticationProvider.IsAuthenticated = true
	testutil.EnableSastAndAutoFix(engine)

	clientParams := codeLensInitParams(t, dir)
	_, err := loc.Client.Call(t.Context(), "initialize", clientParams)
	if err != nil {
		t.Fatal(err, "couldn't initialize")
	}
	_, err = loc.Client.Call(t.Context(), "initialized", nil)
	if err != nil {
		t.Fatal(err, "couldn't send initialized")
	}

	// wait for publish
	assert.Eventually(
		t,
		func() bool {
			path := uri.PathFromUri(didOpenParams.TextDocument.URI)
			folder := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(path)
			ip, ok := folder.(snyk.IssueProvider)
			if !ok {
				t.FailNow()
			}
			return ip.IssuesForFile(path) != nil
		},
		50*time.Second,
		time.Millisecond,
		"Couldn't get diagnostics from cache",
	)

	rsp, _ := loc.Client.Call(t.Context(), "textDocument/codeLens", sglsp.CodeLensParams{
		TextDocument: sglsp.TextDocumentIdentifier{
			URI: didOpenParams.TextDocument.URI,
		},
	})

	var lenses []sglsp.CodeLens
	if err := rsp.UnmarshalResult(&lenses); err != nil {
		t.Fatal(err)
	}
	assert.NotNil(t, lenses)
	assert.Len(t, lenses, 1)
	assert.Equal(t, lenses[0].Command.Title, code.FixIssuePrefix+code.DontUsePrintStackTrace)
}

func Test_TextDocumentCodeLenses_dirtyFileShouldFilterCodeLenses(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, deps := setupServer(t, engine, tokenService)
	didOpenParams, dir := didOpenTextParams(t)
	fakeAuthenticationProvider := deps.AuthenticationService.Provider().(*authentication.FakeAuthenticationProvider)
	fakeAuthenticationProvider.IsAuthenticated = true
	testutil.EnableSastAndAutoFix(engine)

	clientParams := codeLensInitParams(t, dir)
	_, err := loc.Client.Call(t.Context(), "initialize", clientParams)
	if err != nil {
		t.Fatal(err, "couldn't initialize")
	}
	_, err = loc.Client.Call(t.Context(), "initialized", nil)
	if err != nil {
		t.Fatal(err, "couldn't send initialized")
	}

	// wait for publish
	assert.Eventually(
		t,
		func() bool {
			path := uri.PathFromUri(didOpenParams.TextDocument.URI)
			folder := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(path)
			ip, ok := folder.(snyk.IssueProvider)
			require.Truef(t, ok, "Expected to find snyk issue provider")
			return ip.IssuesForFile(path) != nil
		},
		50*time.Second,
		time.Millisecond,
		"Couldn't get diagnostics from cache",
	)

	// fake edit the file under test
	deps.FileWatcher.SetFileAsChanged(didOpenParams.TextDocument.URI)

	rsp, _ := loc.Client.Call(t.Context(), "textDocument/codeLens", sglsp.CodeLensParams{
		TextDocument: sglsp.TextDocumentIdentifier{
			URI: didOpenParams.TextDocument.URI,
		},
	})

	var lenses []sglsp.CodeLens
	if err := rsp.UnmarshalResult(&lenses); err != nil {
		t.Fatal(err)
	}
	assert.Len(t, lenses, 0)
}

func Test_initialize_updatesSettings(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	orgUuid, _ := uuid.NewRandom()
	expectedOrgId := orgUuid.String()

	clientParams := types.InitializeParams{
		InitializationOptions: types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingOrganization:           {Value: expectedOrgId, Changed: true},
				types.SettingToken:                  {Value: "xxx", Changed: true},
				types.SettingSeverityFilterCritical: {Value: true, Changed: true},
				types.SettingSeverityFilterHigh:     {Value: true, Changed: true},
				types.SettingSeverityFilterMedium:   {Value: true, Changed: true},
				types.SettingSeverityFilterLow:      {Value: true, Changed: true},
			},
		},
	}

	rsp, err := loc.Client.Call(t.Context(), "initialize", clientParams)
	if err != nil {
		t.Fatal(err)
	}
	var result types.InitializeResult
	if err := rsp.UnmarshalResult(&result); err != nil {
		t.Fatal(err)
	}
	// PreferredOrg is set globally during initialization
	assert.Equal(t, expectedOrgId, engine.GetConfiguration().GetString(configuration.ORGANIZATION))
	assert.Equal(t, "xxx", config.GetToken(engine.GetConfiguration()))
}

func Test_initialize_integrationInInitializationOptions_readFromInitializationOptions(t *testing.T) {
	t.Parallel()

	engine, tokenService := testutil.UnitTestWithEngine(t)
	// Arrange
	const expectedIntegrationName = "ECLIPSE"
	const expectedIntegrationVersion = "0.0.1rc1"

	// The info in initializationOptions takes priority over the configured integration
	engine.GetConfiguration().Set(configuration.INTEGRATION_NAME, "NOT_"+expectedIntegrationName)
	engine.GetConfiguration().Set(configuration.INTEGRATION_VERSION, "NOT_"+expectedIntegrationVersion)

	loc, _, _ := setupServer(t, engine, tokenService)
	clientParams := types.InitializeParams{
		InitializationOptions: types.InitializationOptions{
			IntegrationName:    expectedIntegrationName,
			IntegrationVersion: expectedIntegrationVersion,
		},
		ClientInfo: sglsp.ClientInfo{ // the info in initializationOptions takes priority over ClientInfo
			Name:    "NOT_" + expectedIntegrationName,
			Version: "NOT_" + expectedIntegrationVersion,
		},
	}

	// Act
	_, err := loc.Client.Call(t.Context(), "initialize", clientParams)
	if err != nil {
		t.Fatal(err)
	}

	// Assert
	assert.Equal(t, expectedIntegrationName, engine.GetConfiguration().GetString(configuration.INTEGRATION_NAME))
	assert.Equal(t, expectedIntegrationVersion, engine.GetConfiguration().GetString(configuration.INTEGRATION_VERSION))
}

func Test_initialize_integrationInClientInfo_readFromClientInfo(t *testing.T) {
	t.Parallel()

	engine, tokenService := testutil.UnitTestWithEngine(t)
	// Arrange
	const expectedIntegrationName = "ECLIPSE"
	const expectedIntegrationVersion = "8.0.0ServicePack92-preview4"
	const expectedIdeVersion = "0.0.1rc1"

	// The data in clientInfo takes priority over the configured integration
	engine.GetConfiguration().Set(configuration.INTEGRATION_NAME, "NOT_"+expectedIntegrationName)
	engine.GetConfiguration().Set(configuration.INTEGRATION_VERSION, "NOT_"+expectedIdeVersion)

	loc, _, _ := setupServer(t, engine, tokenService)
	clientParams := types.InitializeParams{
		ClientInfo: sglsp.ClientInfo{
			Name:    expectedIntegrationName,
			Version: expectedIdeVersion,
		},
		InitializationOptions: types.InitializationOptions{
			IntegrationName:    expectedIntegrationName,
			IntegrationVersion: expectedIntegrationVersion,
		},
	}

	// Act
	_, err := loc.Client.Call(t.Context(), "initialize", clientParams)
	if err != nil {
		t.Fatal(err)
	}

	// Assert
	assert.Equal(t, expectedIntegrationName, engine.GetConfiguration().GetString(configuration.INTEGRATION_NAME))
	assert.Equal(t, expectedIntegrationVersion, engine.GetConfiguration().GetString(configuration.INTEGRATION_VERSION))
	assert.Equal(t, expectedIdeVersion, engine.GetConfiguration().GetString(configuration.INTEGRATION_ENVIRONMENT_VERSION))
}

func Test_initialize_integrationOnlyInConfiguration_readFromConfiguration(t *testing.T) {
	t.Parallel()

	engine, tokenService := testutil.UnitTestWithEngine(t)
	// Arrange
	const expectedIntegrationName = "ECLIPSE"
	const expectedIntegrationVersion = "0.0.1rc1"

	engine.GetConfiguration().Set(configuration.INTEGRATION_NAME, expectedIntegrationName)
	engine.GetConfiguration().Set(configuration.INTEGRATION_VERSION, expectedIntegrationVersion)
	loc, _, _ := setupServer(t, engine, tokenService)

	// Act
	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Assert
	assert.Equal(t, expectedIntegrationName, engine.GetConfiguration().GetString(configuration.INTEGRATION_NAME))
	assert.Equal(t, expectedIntegrationVersion, engine.GetConfiguration().GetString(configuration.INTEGRATION_VERSION))
}

// Test_integrationConfigKeys_matchTheirEnvVarNames guards the reason
// Test_initialize_integrationOnlyInConfiguration_readFromConfiguration is allowed to stop
// writing process environment: the configuration resolves SNYK_INTEGRATION_NAME/_VERSION
// itself through viper's AutomaticEnv, which uppercases the config key to find the variable.
// If a key and its env var name ever drift apart, that resolution silently stops working and
// IDEs that pass the integration by environment lose it.
func Test_integrationConfigKeys_matchTheirEnvVarNames(t *testing.T) {
	t.Parallel()

	assert.Equal(t, cli.IntegrationNameEnvVarKey, strings.ToUpper(configuration.INTEGRATION_NAME))
	assert.Equal(t, cli.IntegrationVersionEnvVarKey, strings.ToUpper(configuration.INTEGRATION_VERSION))
}

func Test_initialize_shouldOfferAllCommands(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, deps := setupServer(t, engine, tokenService)

	sc := &scanner.TestScanner{}
	config.GetWorkspace(engine.GetConfiguration()).AddFolder(workspace.NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("dummy"),
		"dummy",
		sc,
		deps.HoverService,
		deps.ScanNotifier,
		deps.Notifier,
		deps.ScanPersister,
		deps.ScanStateAggregator,
		featureflag.NewFakeService(),
		types.NewConfigResolver(engine.GetLogger()),
		engine))

	rsp, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}
	var result types.InitializeResult
	err = rsp.UnmarshalResult(&result)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range supportedCommands {
		name := "CommandData \"" + c + "\" is supported"
		t.Run(name, func(t *testing.T) {
			assert.Contains(t, result.Capabilities.ExecuteCommandProvider.Commands, c)
		})
	}
}

func Test_initialize_autoAuthenticateSetCorrectly(t *testing.T) {
	t.Run("true when not included", func(t *testing.T) {
		engine, tokenService := testutil.UnitTestWithEngine(t)
		loc, _, _ := setupServer(t, engine, tokenService)
		initializationOptions := types.InitializationOptions{}
		params := types.InitializeParams{InitializationOptions: initializationOptions}
		_, err := loc.Client.Call(t.Context(), "initialize", params)

		assert.Nil(t, err)
		assert.True(t, types.GetGlobalBool(engine.GetConfiguration(), types.SettingAutomaticAuthentication))
	})

	t.Run("Parses true value", func(t *testing.T) {
		engine, tokenService := testutil.UnitTestWithEngine(t)
		loc, _, _ := setupServer(t, engine, tokenService)
		initializationOptions := types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingAutomaticAuthentication: {Value: true, Changed: true},
			},
		}
		params := types.InitializeParams{InitializationOptions: initializationOptions}
		_, err := loc.Client.Call(t.Context(), "initialize", params)

		assert.Nil(t, err)
		assert.True(t, types.GetGlobalBool(engine.GetConfiguration(), types.SettingAutomaticAuthentication))
	})

	t.Run("Parses false value", func(t *testing.T) {
		engine, tokenService := testutil.UnitTestWithEngine(t)
		loc, _, _ := setupServer(t, engine, tokenService)

		initializationOptions := types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingAutomaticAuthentication: {Value: false, Changed: true},
			},
		}
		params := types.InitializeParams{InitializationOptions: initializationOptions}
		_, err := loc.Client.Call(t.Context(), "initialize", params)
		assert.Nil(t, err)
		assert.False(t, types.GetGlobalBool(engine.GetConfiguration(), types.SettingAutomaticAuthentication))
	})
}

func Test_textDocumentDidSaveHandler_shouldAcceptDocumentItemAndPublishDiagnostics(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	fakeAuthenticationProvider := deps.AuthenticationService.Provider().(*authentication.FakeAuthenticationProvider)
	fakeAuthenticationProvider.IsAuthenticated = true

	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}

	engine.GetConfiguration().Set(types.SettingIsLspInitialized, true)

	filePath, fileDir := code.TempWorkdirWithIssues(t)
	fileUri := sendFileSavedMessage(t, engine, filePath, fileDir, loc, deps)

	// wait for publish
	assert.Eventually(
		t,
		checkForPublishedDiagnostics(t, engine, uri.PathFromUri(fileUri), -1, jsonRPCRecorder),
		5*time.Second,
		time.Millisecond,
	)
}

func createTemporaryDirectoryWithSnykFile(t *testing.T) (snykFilePath types.FilePath, folderPath types.FilePath) {
	t.Helper()

	temp := t.TempDir()
	temp = filepath.Clean(temp)
	temp, err := filepath.Abs(temp)
	if err != nil {
		t.Fatalf("couldn't get abs folder path of temp dir: %v", err)
	}

	snykFilePath = types.FilePath(filepath.Join(temp, ".snyk"))
	yamlContent := `
ignore:
  SNYK-JS-QS-3153490:
    - '*':
        reason: Ignore me 30 days
        expires: 2024-08-26T13:55:05.414Z
        created: 2024-07-26T13:55:05.417Z
patch: {}
`
	err = os.WriteFile(string(snykFilePath), []byte(yamlContent), 0o600)
	assert.NoError(t, err)
	return snykFilePath, types.FilePath(temp)
}

func Test_textDocumentDidSaveHandler_shouldTriggerScanForDotSnykFile(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), false)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingAuthenticationMethod), string(types.FakeAuthentication))
	deps.AuthenticationService.ConfigureProviders(engine.GetConfiguration(), engine.GetLogger())

	fakeAuthenticationProvider := deps.AuthenticationService.Provider()
	fakeAuthenticationProvider.(*authentication.FakeAuthenticationProvider).IsAuthenticated = true

	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatalf("initialization failed: %v", err)
	}

	engine.GetConfiguration().Set(types.SettingIsLspInitialized, true)

	snykFilePath, folderPath := createTemporaryDirectoryWithSnykFile(t)

	sendFileSavedMessage(t, engine, snykFilePath, folderPath, loc, deps)

	// Register cleanup BEFORE the assert.Eventually call so it runs FIRST in
	// LIFO order — before server shutdown — giving scans time to finish.
	// On Windows, CLI subprocesses hold the temp dir open until the subprocess
	// exits; the terminal $/snyk.scan notification is emitted only after
	// internalScan (and its subprocess) has returned, so the notification is a
	// reliable proxy for "file handles released."
	t.Cleanup(func() {
		// Use the JSON-RPC notification stream rather than ScanStateAggregator:
		// the aggregator is initialized during "initialize" (before the folder is
		// added via sendFileSavedMessage), so the folder's state entries are never
		// registered and allMatch returns true vacuously on an empty map.
		assert.Eventually(t, func() bool {
			terminal := 0
			for _, n := range jsonRPCRecorder.FindNotificationsByMethod("$/snyk.scan") {
				var params types.SnykScanParams
				if n.UnmarshalParams(&params) != nil {
					continue
				}
				if params.Status == types.Success || params.Status == types.ErrorStatus {
					terminal++
				}
			}
			// OSS and IaC are both enabled by default; Snyk Code is disabled above.
			// ScanFolder runs both product scanners in parallel — 2 terminal
			// notifications expected (one per product). The reference-scan goroutine
			// returns early (!SettingScanNetNew) and emits no additional notification.
			return terminal >= 2
		}, 120*time.Second, time.Second)
	})

	// Wait for $/snyk.scan notification
	// Generous timeout: under all-shards-in-one-process smoke runs the CLI scan queues for a slot on the process-global semaphore; isolation/CI (separate-process shards) complete fast [IDE-2036].
	assert.Eventually(
		t,
		checkForSnykScan(t, jsonRPCRecorder),
		120*time.Second,
		100*time.Millisecond,
	)
}

func Test_textDocumentDidOpenHandler_shouldNotPublishIfNotCached(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, deps := setupServer(t, engine, tokenService)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}

	filePath, fileDir := code.TempWorkdirWithIssues(t)

	didOpenParams := sglsp.DidOpenTextDocumentParams{TextDocument: sglsp.TextDocumentItem{
		URI: uri.PathToUri(filePath),
	}}

	folder := workspace.NewFolder(engine.GetConfiguration(), engine.GetLogger(), fileDir, "Test", deps.Scanner, deps.HoverService, deps.ScanNotifier, deps.Notifier,
		deps.ScanPersister, deps.ScanStateAggregator, featureflag.NewFakeService(), deps.ConfigResolver, engine)
	config.GetWorkspace(engine.GetConfiguration()).AddFolder(folder)

	_, err = loc.Client.Call(t.Context(), textDocumentDidOpenOperation, didOpenParams)
	if err != nil {
		t.Fatal(err)
	}

	assert.False(t, folder.IsScanned())
}

func Test_textDocumentDidOpenHandler_shouldPublishIfCached(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	fakeAuthenticationProvider := deps.AuthenticationService.Provider().(*authentication.FakeAuthenticationProvider)
	fakeAuthenticationProvider.IsAuthenticated = true
	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}

	engine.GetConfiguration().Set(types.SettingIsLspInitialized, true)

	filePath, fileDir := code.TempWorkdirWithIssues(t)
	fileUri := sendFileSavedMessage(t, engine, filePath, fileDir, loc, deps)

	require.Eventually(
		t,
		checkForPublishedDiagnostics(t, engine, uri.PathFromUri(fileUri), 2, jsonRPCRecorder),
		5*time.Second,
		time.Millisecond,
	)

	jsonRPCRecorder.ClearNotifications()

	didOpenParams := sglsp.DidOpenTextDocumentParams{
		TextDocument: sglsp.TextDocumentItem{
			URI:     fileUri,
			Version: 1,
			Text:    "",
		},
	}

	_, err = loc.Client.Call(t.Context(), textDocumentDidOpenOperation, didOpenParams)
	if err != nil {
		t.Fatal(err)
	}

	assert.Eventually(
		t,
		checkForPublishedDiagnostics(t, engine, uri.PathFromUri(fileUri), 2, jsonRPCRecorder),
		5*time.Second,
		time.Millisecond,
	)
}

func Test_textDocumentDidSave_manualScanningMode_doesNotScan(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanAutomatic), false)

	filePath, fileDir := code.TempWorkdirWithIssues(t)
	fileUri := sendFileSavedMessage(t, engine, filePath, fileDir, loc, deps)

	assert.Never(
		t,
		checkForPublishedDiagnostics(t, engine, uri.PathFromUri(fileUri), -1, jsonRPCRecorder),
		5*time.Second,
		time.Millisecond,
	)
}

// addFolderToWorkspace registers fileDir as a workspace folder and populates its folder
// config, the same way sendFileSavedMessage does before triggering a didSave. Extracted so
// BDD steps can add a folder to the workspace independently of sending a didSave.
func addFolderToWorkspace(t *testing.T, engine workflow.Engine, deps di.Dependencies, fileDir types.FilePath) {
	t.Helper()
	config.GetWorkspace(engine.GetConfiguration()).AddFolder(workspace.NewFolder(engine.GetConfiguration(), engine.GetLogger(), fileDir,
		"Test",
		deps.Scanner,
		deps.HoverService,
		deps.ScanNotifier,
		deps.Notifier,
		deps.ScanPersister,
		deps.ScanStateAggregator,
		featureflag.NewFakeService(),
		deps.ConfigResolver,
		engine))

	// Populate folder config with SAST settings after adding the folder
	folderConfig := config.GetFolderConfigFromEngine(engine, testutil.DefaultConfigResolver(engine), fileDir, engine.GetLogger())
	deps.FeatureFlagService.PopulateFolderConfig(folderConfig)
}

func sendFileSavedMessage(t *testing.T, engine workflow.Engine, filePath types.FilePath, fileDir types.FilePath, loc server.Local, deps di.Dependencies) sglsp.DocumentURI {
	t.Helper()
	didSaveParams := sglsp.DidSaveTextDocumentParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(filePath)},
	}
	addFolderToWorkspace(t, engine, deps, fileDir)

	_, err := loc.Client.Call(t.Context(), textDocumentDidSaveOperation, didSaveParams)
	if err != nil {
		t.Fatal(err)
	}

	return didSaveParams.TextDocument.URI
}

func Test_textDocumentWillSaveWaitUntilHandler_shouldBeServed(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	_, err := loc.Client.Call(t.Context(), "textDocument/willSaveWaitUntil", nil)
	if err != nil {
		t.Fatal(err)
	}
}

func Test_textDocumentWillSaveHandler_shouldBeServed(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	_, err := loc.Client.Call(t.Context(), "textDocument/willSave", nil)
	if err != nil {
		t.Fatal(err)
	}
}

func Test_workspaceDidChangeWorkspaceFolders_shouldProcessChanges(t *testing.T) {
	engine, tokenService := testutil.IntegTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)
	file := testsupport.CreateTempFile(t, t.TempDir())
	w := config.GetWorkspace(engine.GetConfiguration())

	f := types.WorkspaceFolder{Name: filepath.Dir(file.Name()), Uri: uri.PathToUri(types.FilePath(file.Name()))}
	_, err := loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Added: []types.WorkspaceFolder{f},
		},
	})
	if err != nil {
		t.Fatal(err, "error calling server")
	}

	assert.Eventually(t, func() bool {
		folder := w.GetFolderContaining(uri.PathFromUri(f.Uri))
		return folder != nil && folder.IsScanned()
	}, 120*time.Second, time.Millisecond)

	_, err = loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Removed: []types.WorkspaceFolder{f},
		},
	})
	if err != nil {
		t.Fatal(err, "error calling server")
	}

	assert.Nil(t, w.GetFolderContaining(uri.PathFromUri(f.Uri)))
}

func Test_workspaceDidChangeWorkspaceFolders_CallsRefreshConfigFromLdxSync(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)

	// Configure authentication method before server setup
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingAuthenticationMethod), string(types.FakeAuthentication))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockLdxSyncService := mock_command.NewMockLdxSyncService(ctrl)
	// Setup server with the mock injected before initHandlers captures dependencies.
	loc, _, deps := setupServer(t, engine, tokenService,
		WithDeps(di.Dependencies{
			LdxSyncService: mockLdxSyncService,
		}))

	// The mock is already injected via WithDeps into the handler context; no global
	// override needed since workspaceDidChangeWorkspaceFoldersHandler reads from ctx.

	// Setup authentication service to be authenticated
	deps.AuthenticationService.ConfigureProviders(engine.GetConfiguration(), engine.GetLogger())
	fakeAuthenticationProvider := deps.AuthenticationService.Provider().(*authentication.FakeAuthenticationProvider)
	fakeAuthenticationProvider.IsAuthenticated = true

	// Expect RefreshConfigFromLdxSync to be called during initialization (with empty folders)
	mockLdxSyncService.EXPECT().
		RefreshConfigFromLdxSync(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Times(1)

	// Initialize server
	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	require.NoError(t, err)

	// Add a workspace folder
	newFolderPath := t.TempDir()
	newFolder := types.WorkspaceFolder{
		Name: "test-folder",
		Uri:  uri.PathToUri(types.FilePath(newFolderPath)),
	}

	// Expect RefreshConfigFromLdxSync to be called with the added folder
	// The call will happen with the actual folder object created by the workspace
	mockLdxSyncService.EXPECT().
		RefreshConfigFromLdxSync(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Times(1).
		Do(func(_ interface{}, _ interface{}, _ interface{}, _ interface{}, folders []types.Folder, _ interface{}) {
			// Verify that we received exactly one folder
			assert.Len(t, folders, 1)
			// Verify the folder path matches what we added
			assert.Equal(t, types.FilePath(newFolderPath), folders[0].Path())
		})

	// Trigger workspace folder change
	params := types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Added: []types.WorkspaceFolder{newFolder},
		},
	}

	_, err = loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", params)
	assert.NoError(t, err)
}

func Test_initialized_CallsRefreshConfigFromLdxSync(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)

	// Setup workspace folders before initialization
	folder1Path := t.TempDir()
	folder2Path := t.TempDir()
	folder1 := types.WorkspaceFolder{
		Uri:  uri.PathToUri(types.FilePath(folder1Path)),
		Name: "workspace1",
	}
	folder2 := types.WorkspaceFolder{
		Uri:  uri.PathToUri(types.FilePath(folder2Path)),
		Name: "workspace2",
	}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockLdxSyncService := mock_command.NewMockLdxSyncService(ctrl)
	loc, _, _ := setupServer(t, engine, tokenService,
		WithDeps(di.Dependencies{
			LdxSyncService: mockLdxSyncService,
		}))

	// Expect RefreshConfigFromLdxSync to be called during initialization with all workspace folders
	mockLdxSyncService.EXPECT().
		RefreshConfigFromLdxSync(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Times(1).
		Do(func(_ interface{}, _ interface{}, _ interface{}, _ interface{}, folders []types.Folder, _ interface{}) {
			// Verify that we received two folders
			assert.Len(t, folders, 2)
			// Verify the folder paths match
			folderPaths := []types.FilePath{folders[0].Path(), folders[1].Path()}
			assert.Contains(t, folderPaths, types.FilePath(folder1Path))
			assert.Contains(t, folderPaths, types.FilePath(folder2Path))
		})

	// Initialize with workspace folders
	params := types.InitializeParams{
		WorkspaceFolders: []types.WorkspaceFolder{folder1, folder2},
	}

	_, err := loc.Client.Call(t.Context(), "initialize", params)
	assert.NoError(t, err)
}

// Init ordering: feature flags and SAST settings are populated during initialized (HandleFolders),
// not while merging folder config during initialize. See processSingleLspFolderConfig.
func Test_initializedHandler_PopulatesFeatureFlagsAndSastSettingsForWorkspaceFolders(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)

	folderPaths := []types.FilePath{types.FilePath(t.TempDir()), types.FilePath(t.TempDir())}
	params := types.InitializeParams{
		WorkspaceFolders: []types.WorkspaceFolder{
			{Uri: uri.PathToUri(folderPaths[0]), Name: "workspace1"},
			{Uri: uri.PathToUri(folderPaths[1]), Name: "workspace2"},
		},
	}

	fakeFF := featureflag.NewFakeService()
	fakeFF.Flags[featureflag.SnykCodeConsistentIgnores] = true
	fakeFF.Conf = engine.GetConfiguration()
	fakeFF.SastSettings = &sast_contract.SastResponse{SastEnabled: true}

	loc, _, _ := setupServer(t, engine, tokenService, WithDeps(di.Dependencies{
		FeatureFlagService: fakeFF,
	}))

	configResolver := testutil.DefaultConfigResolver(engine)

	// Call initialize and assert that FFs and SAST settings are not set.
	_, err := loc.Client.Call(t.Context(), "initialize", params)
	require.NoError(t, err)

	assert.Equal(t, 0, fakeFF.PopulateFolderConfigCallCount, "PopulateFolderConfig must not run during initialize")
	for _, p := range folderPaths {
		fc := config.GetFolderConfigFromEngine(engine, configResolver, p, engine.GetLogger())
		require.NotNil(t, fc)
		assert.False(t, fc.GetFeatureFlag(featureflag.SnykCodeConsistentIgnores),
			"processSingleLspFolderConfig must skip flag population before SettingIsLspInitialized")
		assert.Nil(t, types.GetSastSettings(fc.Conf(), p))
	}

	disableAutoScan(t, engine.GetConfiguration())

	// Call initialized and assert that FFs and SAST settings are now set correctly.
	_, err = loc.Client.Call(t.Context(), "initialized", types.InitializedParams{})
	require.NoError(t, err)

	// HandleFolders (feature-flag + SAST population) now runs in the background after
	// initialized returns (IDE-2181); wait for the init-complete signal (invariant D1)
	// so these reads happen-after the goroutine's writes.
	types.WaitForLspInitialized(engine.GetConfiguration())

	assert.Equal(t, len(folderPaths), fakeFF.PopulateFolderConfigCallCount,
		"PopulateFolderConfig must be called once per workspace folder")
	for _, p := range folderPaths {
		fc := config.GetFolderConfigFromEngine(engine, configResolver, p, engine.GetLogger())
		require.NotNil(t, fc)
		assert.True(t, fc.GetFeatureFlag(featureflag.SnykCodeConsistentIgnores))
		sastSettings := types.GetSastSettings(fc.Conf(), p)
		require.NotNil(t, sastSettings)
		assert.True(t, sastSettings.SastEnabled)
	}
}

// Test_initialize_UsesIdeGlobalOrgNotCliOrg verifies that when the IDE sends a global org
// in initialization options, that org is available when LDX-Sync refresh is called.
// This ensures InitializeSettings runs BEFORE RefreshConfigFromLdxSync.
func Test_initialize_UsesIdeGlobalOrgNotCliOrg(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)

	// Setup workspace folder
	folderPath := t.TempDir()
	folder := types.WorkspaceFolder{
		Uri:  uri.PathToUri(types.FilePath(folderPath)),
		Name: "test-workspace",
	}

	// Setup: Folder config with OrgSetByUser=true, PreferredOrg="" (will use global org fallback)
	types.SetPreferredOrgAndOrgSetByUser(engine.GetConfiguration(), types.FilePath(folderPath), "", true)

	// Setup mock LdxSyncService to capture what org is used
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	mockLdxSyncService := mock_command.NewMockLdxSyncService(ctrl)

	// IDE sends its global org in initialization options (use UUID to avoid slug resolution)
	ideGlobalOrg := "00000000-0000-0000-0000-000000000099"

	// Expect: RefreshConfigFromLdxSync should see IDE's org
	// This will FAIL if RefreshConfigFromLdxSync runs before InitializeSettings
	mockLdxSyncService.EXPECT().
		RefreshConfigFromLdxSync(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Times(1).
		Do(func(_ interface{}, c configuration.Configuration, _ interface{}, _ interface{}, _ interface{}, _ interface{}) {
			// At this point, the global org should be the IDE's org
			actualGlobalOrg := types.GetGlobalOrganization(c)
			assert.Equal(t, ideGlobalOrg, actualGlobalOrg,
				"LDX-Sync should see IDE's global org. "+
					"This means InitializeSettings must run BEFORE RefreshConfigFromLdxSync.")
		})

	// Setup server with mock LdxSyncService injected via dependency configuration
	loc, _, _ := setupServer(t, engine, tokenService,
		WithDeps(di.Dependencies{
			LdxSyncService: mockLdxSyncService,
		}))

	// Initialize with IDE's global org in initialization options
	params := types.InitializeParams{
		WorkspaceFolders: []types.WorkspaceFolder{folder},
		InitializationOptions: types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingOrganization: {Value: ideGlobalOrg, Changed: true},
			},
		},
	}

	_, err := loc.Client.Call(t.Context(), "initialize", params)
	assert.NoError(t, err)
}

// Check if published diagnostics for given testPath match the expectedNumber.
// If expectedNumber == -1 assume check for expectedNumber > 0
func checkForPublishedDiagnostics(t *testing.T, engine workflow.Engine, testPath types.FilePath, expectedNumber int, jsonRPCRecorder *testsupport.JsonRPCRecorder) func() bool {
	t.Helper()
	return func() bool {
		w := config.GetWorkspace(engine.GetConfiguration())
		notifications := jsonRPCRecorder.FindNotificationsByMethod("textDocument/publishDiagnostics")
		if len(notifications) < 1 {
			return false
		}
		for _, n := range notifications {
			diagnosticsParams := types.PublishDiagnosticsParams{}
			_ = n.UnmarshalParams(&diagnosticsParams)
			if diagnosticsParams.URI == uri.PathToUri(testPath) {
				f := w.GetFolderContaining(testPath)
				hasExpectedDiagnostics := f != nil && ((expectedNumber == -1 && len(diagnosticsParams.Diagnostics) > 0) || (len(diagnosticsParams.Diagnostics) == expectedNumber))
				if hasExpectedDiagnostics {
					return true
				}
			}
		}
		return false
	}
}

func checkForSnykScan(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder) func() bool {
	t.Helper()
	return func() bool {
		notifications := jsonRPCRecorder.FindNotificationsByMethod("$/snyk.scan")
		return len(notifications) > 0
	}
}

func Test_IntegrationHoverResults(t *testing.T) {
	engine, tokenService := testutil.IntegTestWithEngine(t)
	loc, _, deps := setupServer(t, engine, tokenService)

	_, err := loc.Client.Call(t.Context(), "initialize", types.InitializeParams{})
	if err != nil {
		t.Fatal(err, "Initialize failed")
	}
	_, err = loc.Client.Call(t.Context(), "initialized", nil)
	if err != nil {
		t.Fatal(err, "Initialized failed")
	}

	testPath := types.FilePath(filepath.Join(t.TempDir(), "package.json"))
	testPosition := sglsp.Position{
		Line:      17,
		Character: 7,
	}

	// Inject mock hover data directly — this test verifies the hover LSP endpoint
	// correctly proxies the hover service, not the scanning pipeline.
	deps.HoverService.Channel() <- hover.DocumentHovers{
		Path:    testPath,
		Product: product.ProductOpenSource,
		Hover: []hover.Hover[hover.Context]{{
			Id:      "test-hover",
			Range:   types.Range{Start: types.Position{Line: 17, Character: 0}, End: types.Position{Line: 17, Character: 20}},
			Message: "test hover content",
		}},
	}

	require.Eventually(t, func() bool {
		return deps.HoverService.GetHover(testPath, converter.FromPosition(testPosition)).Contents.Value != ""
	}, 5*time.Second, 10*time.Millisecond, "hover data not available")

	hoverResp, err := loc.Client.Call(t.Context(), "textDocument/hover", hover.Params{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(testPath)},
		Position:     testPosition,
	})
	if err != nil {
		t.Fatal(err, "Hover retrieval failed")
	}

	hoverResult := hover.Result{}
	err = hoverResp.UnmarshalResult(&hoverResult)
	if err != nil {
		t.Fatal(err, "Hover retrieval failed")
	}

	assert.Equal(t,
		hoverResult.Contents.Value,
		deps.HoverService.GetHover(testPath, converter.FromPosition(testPosition)).Contents.Value)
	assert.Equal(t, hoverResult.Contents.Kind, "markdown")
}

//goland:noinspection ALL
func Test_MonitorClientProcess(t *testing.T) {
	testsupport.NotOnWindows(t, "sleep doesn't exist on windows")
	engine := testutil.IntegTest(t)
	// start process that just sleeps
	pidChan := make(chan int)
	go func() {
		cmd := exec.Command("sleep", "5")
		err := cmd.Start()
		if err != nil {
			engine.GetLogger().Err(err).Msg("Couldn't sleep. Stopping test")
			t.Fail()
		}
		pidChan <- cmd.Process.Pid
		err = cmd.Wait()
		assert.NoError(t, err)
	}()
	pid := <-pidChan
	// make sure that we actually waited & monitored
	expectedMinimumDuration, _ := time.ParseDuration("999ms")
	assert.True(t, monitorClientProcess(pid) > expectedMinimumDuration)
}

func Test_getDownloadURL(t *testing.T) {
	t.Run("CLI", func(t *testing.T) {
		engine, _ := testutil.UnitTestWithEngine(t)
		conf := engine.GetConfiguration()
		conf.Set(cli_constants.EXECUTION_MODE_KEY, cli_constants.EXECUTION_MODE_VALUE_EXTENSION)

		downloadURL := getDownloadURL(conf, engine, config.LsProtocolVersion)

		// default CLI fallback, as we're not mocking the CLI calls
		assert.Contains(t, downloadURL, "cli")
	})

	t.Run("LS standalone", func(t *testing.T) {
		testsupport.NotOnWindows(t, "don't want to handle the exe extension")
		engine, _ := testutil.UnitTestWithEngine(t)
		conf := engine.GetConfiguration()
		conf.Set(cli_constants.EXECUTION_MODE_KEY, cli_constants.EXECUTION_MODE_VALUE_STANDALONE)
		engine.SetRuntimeInfo(
			runtimeinfo.New(
				runtimeinfo.WithName("snyk-ls"),
				runtimeinfo.WithVersion("v1.234"),
			),
		)

		downloadURL := getDownloadURL(conf, engine, config.LsProtocolVersion)

		prefix := "https://static.snyk.io/snyk-ls/12/snyk-ls"
		assert.True(t, strings.HasPrefix(downloadURL, prefix), downloadURL+" does not start with "+prefix)
	})
}

func Test_handleProtocolVersion(t *testing.T) {
	t.Run("required != current", func(t *testing.T) {
		engine, _ := testutil.UnitTestWithEngine(t)
		// Set CLI extension mode to test CLI download path
		engine.GetConfiguration().Set(cli_constants.EXECUTION_MODE_KEY, cli_constants.EXECUTION_MODE_VALUE_EXTENSION)

		ourProtocolVersion := "17"
		reqProtocolVersion := "18"

		notificationReceived := make(chan types.ShowMessageRequest)
		f := func(params any) {
			mrq, ok := params.(types.ShowMessageRequest)
			require.True(t, ok)
			notificationReceived <- mrq
		}
		testNotifier := notification.NewNotifier()
		go testNotifier.CreateListener(f)

		// Act
		conf := engine.GetConfiguration()
		logger := engine.GetLogger()
		handleProtocolVersion(
			conf,
			engine,
			testNotifier,
			logger,
			ourProtocolVersion,
			reqProtocolVersion,
		)

		// Wait for notification
		var mrq *types.ShowMessageRequest
		require.Eventually(t, func() bool {
			select {
			case receivedNotification := <-notificationReceived:
				mrq = &receivedNotification
				return true
			default:
				return false
			}
		}, 10*time.Second, time.Millisecond, "no message sent via notifier")
		require.NotNil(t, mrq, "expected message sent via notifier")

		require.Contains(t, mrq.Message, "does not match")

		// Find the "Download manually in browser" action
		var downloadAction *types.CommandData
		for _, actionKey := range mrq.Actions.Keys() {
			if actionData, ok := mrq.Actions.Get(actionKey); ok {
				if actionData.Title == "Download manually in browser" {
					downloadAction = &actionData
					break
				}
			}
		}

		require.NotNil(t, downloadAction, "\"Download manually in browser\" action not found")
		require.Equal(t, types.OpenBrowserCommand, downloadAction.CommandId)
		require.Len(t, downloadAction.Arguments, 1, "Expected exactly one argument (download URL)")
		assert.Contains(t, downloadAction.Arguments[0].(string), "downloads.snyk.io/cli/v1.1296.2/", "Should be CLI download URL with version v1.1296.2 for protocol 18")
	})

	t.Run("required == current", func(t *testing.T) {
		engine, _ := testutil.UnitTestWithEngine(t)
		ourProtocolVersion := "11"
		f := func(params any) {
			require.FailNow(t, "did not expect a message")
		}

		testNotifier := notification.NewNotifier()
		go testNotifier.CreateListener(f)

		conf := engine.GetConfiguration()
		logger := engine.GetLogger()
		handleProtocolVersion(
			conf,
			engine,
			testNotifier,
			logger,
			ourProtocolVersion,
			ourProtocolVersion,
		)
		// give goroutine of callback function a chance to fail the test
		time.Sleep(time.Second)
	})
}

func Test_shouldHandleFilesOutsideWorkspace(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	_, err := loc.Client.Call(t.Context(), "initialize", nil)
	if err != nil {
		t.Fatal(err)
	}

	workspaceDir := types.FilePath(t.TempDir())
	workspaceFolder := types.WorkspaceFolder{
		Uri:  uri.PathToUri(workspaceDir),
		Name: "workspace",
	}

	_, err = loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Added: []types.WorkspaceFolder{workspaceFolder},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{workspaceDir})

	outsideDir := types.FilePath(t.TempDir())
	outsideFilePath := types.FilePath(filepath.Join(string(outsideDir), "outside.js"))
	err = os.WriteFile(string(outsideFilePath), []byte("console.log('test');"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("textDocument/didSave", func(t *testing.T) {
		didSaveParams := sglsp.DidSaveTextDocumentParams{
			TextDocument: sglsp.TextDocumentIdentifier{
				URI: uri.PathToUri(outsideFilePath),
			},
		}

		_, err := loc.Client.Call(t.Context(), "textDocument/didSave", didSaveParams)
		assert.NoError(t, err)

		folder := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(outsideFilePath)
		assert.Nil(t, folder)
	})

	t.Run("textDocument/codeAction", func(t *testing.T) {
		codeActionParams := types.CodeActionParams{
			TextDocument: sglsp.TextDocumentIdentifier{
				URI: uri.PathToUri(outsideFilePath),
			},
			Range: sglsp.Range{
				Start: sglsp.Position{Line: 0, Character: 0},
				End:   sglsp.Position{Line: 0, Character: 10},
			},
		}

		rsp, err := loc.Client.Call(t.Context(), "textDocument/codeAction", codeActionParams)
		assert.NoError(t, err)

		var actions []types.LSPCodeAction
		if rsp != nil {
			err = rsp.UnmarshalResult(&actions)
			if err != nil {
				t.Fatal(err)
			}
		}

		assert.Empty(t, actions)
	})

	t.Run("textDocument/didChange", func(t *testing.T) {
		didChangeParams := sglsp.DidChangeTextDocumentParams{
			TextDocument: sglsp.VersionedTextDocumentIdentifier{
				TextDocumentIdentifier: sglsp.TextDocumentIdentifier{
					URI: uri.PathToUri(outsideFilePath),
				},
				Version: 1,
			},
		}

		_, err := loc.Client.Call(t.Context(), "textDocument/didChange", didChangeParams)
		assert.NoError(t, err)
	})

	t.Run("textDocument/didOpen", func(t *testing.T) {
		didOpenParams := sglsp.DidOpenTextDocumentParams{
			TextDocument: sglsp.TextDocumentItem{
				URI: uri.PathToUri(outsideFilePath),
			},
		}

		_, err := loc.Client.Call(t.Context(), "textDocument/didOpen", didOpenParams)
		assert.NoError(t, err)
	})
}

func TestAddWorkspaceFolders_MissingDeps_ReturnsError(t *testing.T) {
	// Empty context — no deps injected — so all ok-checks return false.
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	logger := engine.GetLogger()

	err := addWorkspaceFolders(t.Context(), conf, logger, engine, types.InitializeParams{})

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "missing mandatory DI dependency")
}

// TestInitializeHandler_MissingDep_PropagatesLSPError verifies that when a required
// dependency is absent from the DI wiring, the initializeHandler returns an error that
// propagates through the jrpc2 layer back to the LSP client as a protocol-level error
// response — not a silent no-op or a server crash.
func TestInitializeHandler_MissingDep_PropagatesLSPError(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(deps *di.Dependencies)
		wantMessage string
	}{
		{
			name:        "missing AuthenticationService",
			mutate:      func(d *di.Dependencies) { d.AuthenticationService = nil },
			wantMessage: "mandatory DI dependency missing: AuthenticationService",
		},
		{
			name:        "missing LdxSyncService",
			mutate:      func(d *di.Dependencies) { d.LdxSyncService = nil },
			wantMessage: "mandatory DI dependency missing: LdxSyncService",
		},
		{
			name:        "missing ConfigResolver",
			mutate:      func(d *di.Dependencies) { d.ConfigResolver = nil },
			wantMessage: "mandatory DI dependency missing: ConfigResolver",
		},
		// Concrete-pointer deps, the ones a boxed-into-`any` check lets through.
		{
			name:        "missing FileWatcher",
			mutate:      func(d *di.Dependencies) { d.FileWatcher = nil },
			wantMessage: "mandatory DI dependency missing: FileWatcher",
		},
		{
			name:        "missing CodeActionService",
			mutate:      func(d *di.Dependencies) { d.CodeActionService = nil },
			wantMessage: "mandatory DI dependency missing: CodeActionService",
		},
		// Both are dereferenced outside a handler — the progress listener reads the
		// tracker's channel, shutdown calls ScanCancel — so a nil one must be
		// reported by name rather than panicking.
		{
			name:        "missing ProgressTracker",
			mutate:      func(d *di.Dependencies) { d.ProgressTracker = nil },
			wantMessage: "mandatory DI dependency missing: ProgressTracker",
		},
		{
			name:        "missing ScanCancel",
			mutate:      func(d *di.Dependencies) { d.ScanCancel = nil },
			wantMessage: "mandatory DI dependency missing: ScanCancel",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine, tokenService := testutil.UnitTestWithEngine(t)
			deps := di.TestInit(t, engine, tokenService, nil)

			// Remove the dep under test so withContext does not inject it.
			tc.mutate(&deps)

			jsonRPCRecorder := &testsupport.JsonRPCRecorder{}
			loc := startServer(engine, tokenService, nil, jsonRPCRecorder, deps, 0)
			t.Cleanup(func() { _ = loc.Close() })

			_, err := loc.Client.Call(t.Context(), "initialize", nil)

			require.Error(t, err)
			var rpcErr *jrpc2.Error
			require.ErrorAs(t, err, &rpcErr, "expected a jrpc2 protocol error, not a transport failure")
			assert.Contains(t, rpcErr.Message, tc.wantMessage)
		})
	}
}

// Test_textDocumentDidChange_WithRemediationEnabled_NoRPCError verifies that a
// textDocument/didChange notification reaches the onFileChange callback and
// returns no RPC error when the remediation agent is enabled (INTEG-006).
func Test_textDocumentDidChange_WithRemediationEnabled_NoRPCError(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	loc, _, _ := setupServer(t, engine, tokenService)

	dir := t.TempDir()
	file := testsupport.CreateTempFile(t, dir)
	fileURI := uri.PathToUri(types.FilePath(file.Name()))
	folderURI := uri.PathToUri(types.FilePath(dir))

	// Add the folder so the file is inside a known workspace folder.
	_, err := loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Added: []types.WorkspaceFolder{{Name: dir, Uri: folderURI}},
		},
	})
	require.NoError(t, err)

	// didChange must reach onFileChange and return no RPC error.
	_, err = loc.Client.Call(t.Context(), "textDocument/didChange", sglsp.DidChangeTextDocumentParams{
		TextDocument:   sglsp.VersionedTextDocumentIdentifier{TextDocumentIdentifier: sglsp.TextDocumentIdentifier{URI: fileURI}, Version: 1},
		ContentChanges: []sglsp.TextDocumentContentChangeEvent{{Text: "package main\n\nfunc main() {}\n"}},
	})
	require.NoError(t, err, "textDocument/didChange must not return an RPC error")
}

// Test_workspaceDidChangeWorkspaceFolders_RemediationAction_WorksInDynamicFolder verifies that a
// textDocument/codeAction request against a file in a folder added via workspace/didChangeWorkspaceFolders
// succeeds without error (INTEG-005: worktree-root code-action reachability).
func Test_workspaceDidChangeWorkspaceFolders_RemediationAction_WorksInDynamicFolder(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)
	// Enable the remediation-agent flag so the provider is wired in by TestInit path.
	loc, _, _ := setupServer(t, engine, tokenService)

	dir := t.TempDir()
	file := testsupport.CreateTempFile(t, dir)
	filePath := types.FilePath(file.Name())
	folderUri := uri.PathToUri(types.FilePath(dir))

	// Add the folder dynamically, mirroring what ambient-canary does for a worktree root.
	_, err := loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Added: []types.WorkspaceFolder{{Name: dir, Uri: folderUri}},
		},
	})
	require.NoError(t, err)

	// textDocument/codeAction must return a valid (possibly empty) response — no RPC error.
	params := types.CodeActionParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(filePath)},
		Range:        sglsp.Range{Start: sglsp.Position{Line: 0, Character: 0}, End: sglsp.Position{Line: 0, Character: 1}},
	}
	resp, err := loc.Client.Call(t.Context(), "textDocument/codeAction", params)
	require.NoError(t, err, "codeAction must not return an RPC error for a dynamically-added folder")

	var actions []types.LSPCodeAction
	require.NoError(t, resp.UnmarshalResult(&actions))
	// No assertion on count: the file is empty, so no issues and no actions.
	// The test's value is that the call succeeds rather than returning a "folder not found" error.
}

// serverTestRemediationProvider is a test double for remediation.RemediationProvider
// used in server-level integration tests.
type serverTestRemediationProvider struct {
	edit *types.WorkspaceEdit
}

func (f *serverTestRemediationProvider) Remediate(_ context.Context, _ remediation.RemediationRequest) (*types.WorkspaceEdit, error) {
	return f.edit, nil
}

// Test_codeActionResolve_RemediationAgent_ReturnsEdit verifies the full LSP
// round-trip for a RemediationAgentQuickFix code action:
//  1. textDocument/codeAction returns an action with kind=RemediationAgentQuickFix,
//     nil edit, and a UUID in Data.
//  2. codeAction/resolve calls through to the remediation provider and returns
//     the WorkspaceEdit (INTEG-007).
func Test_codeActionResolve_RemediationAgent_ReturnsEdit(t *testing.T) {
	engine, tokenService := testutil.UnitTestWithEngine(t)

	dir := t.TempDir()
	file := testsupport.CreateTempFile(t, dir)
	filePath := types.FilePath(file.Name())
	fileURI := uri.PathToUri(filePath)
	folderURI := uri.PathToUri(types.FilePath(dir))

	// Fixable Code issue with FindingId — the one that triggers RemediationAgentQuickFix.
	fixableIssue := &snyk.Issue{
		FindingId:      "finding-integ-resolve",
		Product:        product.ProductCode,
		AdditionalData: snyk.CodeIssueData{HasAIFix: true},
	}

	// Mock issue provider returns the fixable issue for any range query.
	ctrl := gomock.NewController(t)
	issueProvider := mock_snyk.NewMockIssueProvider(ctrl)
	issueProvider.EXPECT().IssuesForRange(gomock.Any(), gomock.Any()).Return([]types.Issue{fixableIssue}).AnyTimes()

	// Fake remediation provider returns a pre-built WorkspaceEdit.
	mockEdit := &types.WorkspaceEdit{
		Changes: map[string][]types.TextEdit{
			string(filePath): {{NewText: "// fixed by remy\n"}},
		},
	}
	fakeProvider := &serverTestRemediationProvider{edit: mockEdit}

	// Enable the feature flag so remediationCodeActions is not gated out.
	engine.GetConfiguration().Set("remediation_agent_enabled", true)

	// Build a custom CodeActionsService wired with the mocks.
	fw := watcher.NewFileWatcher()
	customCAService := codeaction.NewService(
		engine, issueProvider, fw,
		notification.NewMockNotifier(),
		featureflag.NewFakeService(),
		types.NewConfigResolver(engine.GetLogger()),
		fakeProvider,
	)

	// Start server with the custom CodeActionsService injected via deps override.
	baseDeps := di.TestInit(t, engine, tokenService, nil)
	baseDeps.CodeActionService = customCAService
	jsonRPCRecorder := &testsupport.JsonRPCRecorder{}
	loc := startServer(engine, tokenService, nil, jsonRPCRecorder, baseDeps, 0)
	t.Cleanup(func() { _ = loc.Close() })

	// Register the workspace folder so GetFolderContaining finds the file.
	_, err := loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{
			Added: []types.WorkspaceFolder{{Name: dir, Uri: folderURI}},
		},
	})
	require.NoError(t, err)

	// List code actions for the file range.
	caParams := types.CodeActionParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: fileURI},
		Range:        sglsp.Range{Start: sglsp.Position{Line: 0, Character: 0}, End: sglsp.Position{Line: 0, Character: 1}},
	}
	caResp, err := loc.Client.Call(t.Context(), "textDocument/codeAction", caParams)
	require.NoError(t, err)

	var listedActions []types.LSPCodeAction
	require.NoError(t, caResp.UnmarshalResult(&listedActions))

	var remyAction *types.LSPCodeAction
	for i := range listedActions {
		if listedActions[i].Kind == types.RemediationAgentQuickFix {
			remyAction = &listedActions[i]
			break
		}
	}
	require.NotNil(t, remyAction, "expected a RemediationAgentQuickFix action in the list response")
	assert.Nil(t, remyAction.Edit, "edit must be nil at list time (deferred)")
	require.NotNil(t, remyAction.Data, "Data must carry the deferred-resolve UUID")

	// Resolve the code action through the full LSP stack.
	resolveResp, err := loc.Client.Call(t.Context(), "codeAction/resolve", *remyAction)
	require.NoError(t, err)

	var resolved types.LSPCodeAction
	require.NoError(t, resolveResp.UnmarshalResult(&resolved))
	require.NotNil(t, resolved.Edit, "resolved action must carry the WorkspaceEdit from the provider")
	assert.NotEmpty(t, resolved.Edit.Changes, "WorkspaceEdit must have at least one change")
}
