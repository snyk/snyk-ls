/*
 * © 2022-2026 Snyk Limited All rights reserved.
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

// Package testutil implements test setup functionality
package testutil

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/snyk/code-client-go/pkg/code"
	"github.com/snyk/code-client-go/pkg/code/sast_contract"
	"github.com/snyk/go-application-framework/pkg/app"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/infrastructure/cli/cli_constants"
	shellenv "github.com/snyk/snyk-ls/internal"
	"github.com/snyk/snyk-ls/internal/constants"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/folderconfig"
	"github.com/snyk/snyk-ls/internal/progress"
	"github.com/snyk/snyk-ls/internal/storage"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/util"
)

// NewMinimalEngine creates a minimal standalone workflow engine that does not require
// *testing.T, making it safe to call from TestMain or other non-test entry points.
// Caller is responsible for any cleanup needed.
func NewMinimalEngine() (workflow.Engine, error) {
	preConf := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	preConf.Set(cli_constants.EXECUTION_MODE_KEY, cli_constants.EXECUTION_MODE_VALUE_STANDALONE)
	isolateUnitTestPreConf(preConf)
	engine := app.CreateAppEngineWithOptions(app.WithConfiguration(preConf))
	if err := config.InitWorkflows(engine); err != nil {
		return nil, err
	}
	_ = engine.Init()
	return engine, nil
}

func IntegTest(t *testing.T) workflow.Engine {
	t.Helper()
	engine, _ := prepareTestHelper(t, testsupport.IntegTestEnvVar, "")
	return engine
}

func IntegTestWithEngine(t *testing.T) (workflow.Engine, *config.TokenServiceImpl) {
	t.Helper()
	return prepareTestHelper(t, testsupport.IntegTestEnvVar, "")
}

// SmokeTest skips unless SMOKE_TESTS=1 and shardEnvVar is set. shardEnvVar is the CI env var
// that enables this test's shard (e.g. "SMOKE_SHARD_4"). Every smoke test must declare its shard.
func SmokeTest(t *testing.T, tokenSecretName string, shardEnvVar string) workflow.Engine {
	t.Helper()
	if os.Getenv(testsupport.SmokeTestEnvVar) == "" {
		t.Skipf("%s is not set", testsupport.SmokeTestEnvVar)
	}
	if os.Getenv(shardEnvVar) == "" {
		t.Skipf("shard env var %s is not set", shardEnvVar)
	}
	engine, _ := prepareTestHelper(t, testsupport.SmokeTestEnvVar, tokenSecretName)
	return engine
}

// SmokeTestWithEngine returns both engine and tokenService. shardEnvVar is the CI env var that
// enables this test's shard (e.g. "SMOKE_SHARD_1"). Every smoke test must declare its shard.
func SmokeTestWithEngine(t *testing.T, tokenSecretName string, shardEnvVar string) (workflow.Engine, *config.TokenServiceImpl) {
	t.Helper()
	if os.Getenv(testsupport.SmokeTestEnvVar) == "" {
		t.Skipf("%s is not set", testsupport.SmokeTestEnvVar)
	}
	if os.Getenv(shardEnvVar) == "" {
		t.Skipf("shard env var %s is not set", shardEnvVar)
	}
	return prepareTestHelper(t, testsupport.SmokeTestEnvVar, tokenSecretName)
}

const (
	// unitTestAPIURL points unit tests at a closed port. A unit test must not
	// depend on the network: reaching the real API makes the result vary with
	// whatever credentials the host or its proxy supplies.
	unitTestAPIURL = "http://127.0.0.1:1"
	unitTestToken  = "00000000-0000-0000-0000-000000000001"
	unitTestOrg    = "00000000-0000-0000-0000-000000000000"

	// Unexported GAF internal keys cleared/disabled on unit test preConf so
	// engine.Init() neither inherits host machine credentials nor dials
	// 127.0.0.1:1 (which adds a 1-2s TCP SYN-retry stall per call on Windows).
	configKeyContributorsEnabled    = "internal_snyk_contributors_enabled"
	configKeyMachineIdentityStorage = "INTERNAL_MACHINE_IDENTITY_STORAGE"
)

func isolateUnitTestPreConf(preConf configuration.Configuration) {
	preConf.Set(configuration.API_URL, unitTestAPIURL)
	preConf.Set(configuration.AUTHENTICATION_TOKEN, unitTestToken)
	preConf.Set(configuration.AUTHENTICATION_BEARER_TOKEN, "")
	preConf.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "")
	preConf.Set(configKeyMachineIdentityStorage, "")
	preConf.Set(configuration.ORGANIZATION, unitTestOrg)
	preConf.Set(configKeyContributorsEnabled, false)
}

func UnitTest(t *testing.T) workflow.Engine {
	t.Helper()
	engine, _ := UnitTestWithEngine(t)
	return engine
}

func initStandaloneTestPreEngine(t *testing.T, binarySearchPaths []string, configurePreConf func(configuration.Configuration)) workflow.Engine {
	t.Helper()
	preConf := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	preConf.Set(types.SettingBinarySearchPaths, binarySearchPaths)
	preConf.Set(cli_constants.EXECUTION_MODE_KEY, cli_constants.EXECUTION_MODE_VALUE_STANDALONE)
	preConf.PersistInStorage(folderconfig.ConfigMainKey)
	if configurePreConf != nil {
		configurePreConf(preConf)
	}
	preEngine := app.CreateAppEngineWithOptions(app.WithConfiguration(preConf))
	if err := config.InitWorkflows(preEngine); err != nil {
		t.Fatalf("failed to initialize workflows on pre-configured engine: %v", err)
	}
	if err := preEngine.Init(); err != nil {
		t.Logf("unable to initialize workflow engine: %v", err)
	}
	return preEngine
}

func UnitTestWithEngine(t *testing.T) (workflow.Engine, *config.TokenServiceImpl) {
	t.Helper()
	_ = os.Setenv(shellenv.DisableShellEnvLoadingEnvVar, "1") //nolint:usetesting // t.Setenv panics when called from a parallel test (Go 1.25+)
	engine, ts := config.InitEngine(initStandaloneTestPreEngine(t, []string{}, isolateUnitTestPreConf))
	conf := engine.GetConfiguration()
	logger := engine.GetLogger()

	err := types.WaitForDefaultEnv(t.Context(), conf)
	if err != nil {
		t.Fatal(err)
	}

	config.SetupLogging(engine, ts, nil)
	config.UpdateApiEndpointsOnConfig(conf, unitTestAPIURL)
	ts.SetToken(conf, unitTestToken)
	types.SetGlobalUser(conf, types.SettingTrustEnabled, false)
	types.SetGlobalUser(conf, types.SettingAutomaticAuthentication, false)
	types.SetGlobalUser(conf, types.SettingAuthenticationMethod, string(types.FakeAuthentication))
	redirectConfigAndDataHome(t, conf, logger)
	CLIDownloadLockFileCleanUp(t, conf)
	config.SetOrganization(conf, unitTestOrg)
	conf.Set(configuration.ORGANIZATION_SLUG, "test-default-org-slug")
	conf.Set(code.ConfigurationSastSettings, &sast_contract.SastResponse{SastEnabled: true, LocalCodeEngine: sast_contract.LocalCodeEngine{
		Enabled: false,
	},
	})
	t.Cleanup(func() {
		cleanupFakeCliFile(conf, logger)
	})

	return engine, ts
}

// RealHTTPTestWithEngine sets up an engine pointed at the default Snyk API with a
// real token. Unlike UnitTestWithEngine, this exercises live HTTP paths and skips
// when no credentials are available.
func RealHTTPTestWithEngine(t *testing.T) (workflow.Engine, *config.TokenServiceImpl) {
	t.Helper()
	_ = os.Setenv(shellenv.DisableShellEnvLoadingEnvVar, "1") //nolint:usetesting // t.Setenv panics when called from a parallel test (Go 1.25+)
	token := testsupport.GetEnvironmentToken("")
	if token == "" {
		t.Skip("SNYK_TOKEN is not set; real-HTTP test requires credentials")
	}
	engine, ts := config.InitEngine(initStandaloneTestPreEngine(t, []string{}, nil))
	conf := engine.GetConfiguration()
	logger := engine.GetLogger()

	err := types.WaitForDefaultEnv(t.Context(), conf)
	if err != nil {
		t.Fatal(err)
	}

	config.SetupLogging(engine, ts, nil)
	config.UpdateApiEndpointsOnConfig(conf, config.DefaultSnykApiUrl)
	ts.SetToken(conf, token)
	types.SetGlobalUser(conf, types.SettingTrustEnabled, false)
	types.SetGlobalUser(conf, types.SettingAutomaticAuthentication, false)
	types.SetGlobalUser(conf, types.SettingAuthenticationMethod, string(types.TokenAuthentication))
	redirectConfigAndDataHome(t, conf, logger)
	CLIDownloadLockFileCleanUp(t, conf)
	config.SetOrganization(conf, "00000000-0000-0000-0000-000000000000")
	conf.Set(configuration.ORGANIZATION_SLUG, "test-default-org-slug")
	conf.Set(code.ConfigurationSastSettings, &sast_contract.SastResponse{SastEnabled: true, LocalCodeEngine: sast_contract.LocalCodeEngine{
		Enabled: false,
	},
	})
	t.Cleanup(func() {
		cleanupFakeCliFile(conf, logger)
	})

	return engine, ts
}

func UnitTestWithCtx(t *testing.T) (workflow.Engine, context.Context) {
	t.Helper()
	engine, _ := UnitTestWithEngine(t)
	ctx := ctx2.NewContextWithDependencies(t.Context(), map[string]any{
		ctx2.DepEngine: engine,
	})
	ctx = ctx2.NewContextWithLogger(ctx, engine.GetLogger())
	return engine, ctx
}

// UnitTestWithMockEngine creates a mock engine with configuration and logger expectations
// for unit tests that do not need a real workflow engine. Unlike SetUpEngineMock, it does
// not require an existing engine.
func UnitTestWithMockEngine(t *testing.T) (*gomock.Controller, *mocks.MockEngine, *mocks.MockConfiguration) {
	t.Helper()
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockEngine := mocks.NewMockEngine(ctrl)
	mockConfig := mocks.NewMockConfiguration(ctrl)
	logger := zerolog.New(io.Discard)

	mockEngine.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	mockEngine.EXPECT().GetLogger().Return(&logger).AnyTimes()

	return ctrl, mockEngine, mockConfig
}

func cleanupFakeCliFile(conf configuration.Configuration, logger *zerolog.Logger) {
	cliPath := conf.GetString(configresolver.UserGlobalKey(types.SettingCliPath))
	if cliPath != "" {
		cliPath = filepath.Clean(cliPath)
	}
	stat, err := os.Stat(cliPath)
	if err != nil {
		return
	}
	if stat.Size() < 1000 {
		err = os.Remove(cliPath)
		if err != nil {
			logger.Warn().Err(err).Msg("Failed to remove fake CLI")
		}
	}
}

func CLIDownloadLockFileCleanUp(t *testing.T, conf configuration.Configuration) {
	t.Helper()
	lockFileName, _ := config.CLIDownloadLockFileName(conf)
	file, _ := os.Open(lockFileName)
	_ = file.Close()
	_ = os.Remove(lockFileName)
	t.Cleanup(func() {
		_ = os.Remove(lockFileName)
	})
}

// NewDrainedProgressTracker returns a Tracker whose channel is drained for the
// life of the test binary, so a producer never blocks on a full channel. Takes no
// *testing.T so it is usable from TestMain too. Nop logger rather than a test
// writer: producers can outlive the test, and logging after it finishes panics.
// ponytail: the drain goroutine never exits — the channel is never closed. Fine
// for test binaries; close the channel if a leak check ever lands.
func NewDrainedProgressTracker() *progress.Tracker {
	logger := zerolog.Nop()
	tracker := progress.NewTracker(&logger)
	go func() {
		for range tracker.Channel() {
		}
	}()
	return tracker
}

func prepareTestHelper(t *testing.T, envVar string, tokenSecretName string) (workflow.Engine, *config.TokenServiceImpl) {
	t.Helper()
	_ = os.Setenv(shellenv.DisableShellEnvLoadingEnvVar, "1") //nolint:usetesting // t.Setenv panics when called from a parallel test (Go 1.25+)
	if os.Getenv(envVar) == "" {
		t.Logf("%s is not set", envVar)
		t.SkipNow()
	}

	engine, ts := config.InitEngine(initStandaloneTestPreEngine(t, []string{}, nil))
	conf := engine.GetConfiguration()
	logger := engine.GetLogger()

	err := types.WaitForDefaultEnv(t.Context(), conf)
	if err != nil {
		t.Fatal(err)
	}
	config.SetupLogging(engine, ts, nil)
	token := testsupport.GetEnvironmentToken(tokenSecretName)
	ts.SetToken(conf, token)
	types.SetGlobalUser(conf, types.SettingAuthenticationMethod, string(types.TokenAuthentication))
	types.SetGlobalUser(conf, types.SettingAutomaticAuthentication, false)
	types.SetGlobalUser(conf, types.SettingSendErrorReports, false)
	types.SetGlobalUser(conf, types.SettingTrustEnabled, false)
	config.SetIssueViewOptionsOnConfig(conf, util.Ptr(types.NewIssueViewOptions(true, true)), logger)
	redirectConfigAndDataHome(t, conf, logger)

	CLIDownloadLockFileCleanUp(t, conf)
	t.Cleanup(func() {
		cleanupFakeCliFile(conf, logger)
	})
	return engine, ts
}

func redirectConfigAndDataHome(t *testing.T, conf configuration.Configuration, logger *zerolog.Logger) {
	t.Helper()
	conf.Set(constants.DataHome, t.TempDir())
	storageFile := filepath.Join(TempDirWithRetry(t), "testStorage")
	s, err := storage.NewStorageWithCallbacks(storage.WithStorageFile(storageFile))
	require.NoError(t, err)
	conf.PersistInStorage(folderconfig.ConfigMainKey)
	conf.SetStorage(s)
	config.SetupStorage(conf, s, logger)
}

func OnlyEnableCode(t *testing.T, engine workflow.Engine) {
	t.Helper()
	conf := engine.GetConfiguration()
	logger := engine.GetLogger()
	types.SetGlobalDeferredFolderScope(conf, types.SettingSnykIacEnabled, false)
	types.SetGlobalDeferredFolderScope(conf, types.SettingSnykOssEnabled, false)
	types.SetGlobalDeferredFolderScope(conf, types.SettingSnykCodeEnabled, true)
	w := config.GetWorkspace(conf)
	if w == nil {
		return
	}
	resolver := DefaultConfigResolver(engine)
	for _, folder := range w.Folders() {
		folderConfig := config.GetFolderConfigFromEngine(engine, resolver, folder.Path(), logger)
		types.SetSastSettings(conf, folderConfig.FolderPath, &sast_contract.SastResponse{
			SastEnabled: true,
			LocalCodeEngine: sast_contract.LocalCodeEngine{
				Enabled: false,
			},
			AutofixEnabled: true,
		})
	}
}

// SetUpEngineMock creates and configures a mock framework engine for testing.
func SetUpEngineMock(t *testing.T, engine workflow.Engine) (*mocks.MockEngine, configuration.Configuration) {
	t.Helper()

	ctrl := gomock.NewController(t)
	mockEngine := mocks.NewMockEngine(ctrl)
	engineConfig := configuration.NewWithOpts(configuration.WithAutomaticEnv())

	fs := pflag.NewFlagSet("test-engine-mock", pflag.ContinueOnError)
	types.RegisterAllConfigurations(fs)
	require.NoError(t, engineConfig.AddFlagSet(fs))

	mockEngine.EXPECT().GetConfiguration().Return(engineConfig).AnyTimes()
	mockEngine.EXPECT().GetLogger().Return(engine.GetLogger()).AnyTimes()

	originalConfig := engine.GetConfiguration()
	engineConfig.Set(constants.DataHome, originalConfig.GetString(constants.DataHome))
	engineConfig.SetStorage(originalConfig.GetStorage())

	fs.VisitAll(func(f *pflag.Flag) {
		key := configresolver.UserGlobalKey(f.Name)
		if originalConfig.IsSet(key) {
			engineConfig.Set(key, originalConfig.Get(key))
		}
	})

	if ws := originalConfig.Get(types.SettingWorkspace); ws != nil {
		engineConfig.Set(types.SettingWorkspace, ws)
	}

	return mockEngine, engineConfig
}

// DefaultConfigResolver creates a ConfigResolver wired to the engine's
// configuration so that GAF-backed settings are resolved correctly in tests.
func DefaultConfigResolver(engine workflow.Engine) *types.ConfigResolver {
	gafConf := engine.GetConfiguration()
	logger := engine.GetLogger()
	fs := pflag.NewFlagSet("test-default-resolver", pflag.ContinueOnError)
	types.RegisterAllConfigurations(fs)
	_ = gafConf.AddFlagSet(fs)
	fm := workflow.ConfigurationOptionsFromFlagset(fs)
	resolver := types.NewConfigResolver(logger)
	prefixKeyResolver := configresolver.New(gafConf, fm)
	resolver.SetPrefixKeyResolver(prefixKeyResolver, gafConf, fm)
	return resolver
}

// WorkflowCapture holds the input data and config captured from a workflow invocation
type WorkflowCapture struct {
	Input  []workflow.Data
	Config configuration.Configuration
}

// MockAndCaptureWorkflowInvocation sets up a mock expectation to capture workflow invocations.
func MockAndCaptureWorkflowInvocation(
	t *testing.T,
	mockEngine *mocks.MockEngine,
	workflowID workflow.Identifier,
	times int,
) chan WorkflowCapture {
	t.Helper()

	// Not closed: async senders may reach the Do() callback after the test's cleanups ran.
	ch := make(chan WorkflowCapture, times)

	mockEngine.EXPECT().InvokeWithInputAndConfig(workflowID, gomock.Any(), gomock.Any()).
		Times(times).
		Do(func(_ any, potentialWorkflowData any, potentialConfig any) {
			workflowData, ok := potentialWorkflowData.([]workflow.Data)
			if !ok {
				t.Fatalf("Expected []workflow.Data as second argument to InvokeWithInputAndConfig, got %T", potentialWorkflowData)
				return
			}
			engineConfig, ok := potentialConfig.(configuration.Configuration)
			if !ok {
				t.Fatalf("Expected configuration.Configuration as third argument to InvokeWithInputAndConfig, got %T", potentialConfig)
				return
			}
			ch <- WorkflowCapture{Input: workflowData, Config: engineConfig}
		}).Return(nil, nil)

	return ch
}

// EnableSastAndAutoFix enables SAST and AutoFix in the engine configuration.
func EnableSastAndAutoFix(engine workflow.Engine) {
	engine.GetConfiguration().Set(
		code.ConfigurationSastSettings,
		&sast_contract.SastResponse{SastEnabled: true, AutofixEnabled: true},
	)
}

func SkipLocally(t *testing.T) {
	t.Helper()
	ciVar := os.Getenv("CI")
	if ciVar == "" {
		t.Skip("not running in CI, skipping test")
	}
}

// SetupFoldersWithOrgs sets up two folders with different organizations.
func SetupFoldersWithOrgs(t *testing.T, engine workflow.Engine) (folderPath1, folderPath2 types.FilePath, globalOrg, folderOrg1, folderOrg2 string) {
	t.Helper()

	globalOrg = "5b1ddf00-0000-0000-0000-000000000001"
	folderOrg1 = "5b1ddf00-0000-0000-0000-000000000002"
	folderOrg2 = "5b1ddf00-0000-0000-0000-000000000003"

	conf := engine.GetConfiguration()
	config.SetOrganization(conf, globalOrg)

	folderPath1 = types.FilePath(t.TempDir())
	folderPath2 = types.FilePath(t.TempDir())

	types.SetPreferredOrgAndOrgSetByUser(conf, folderPath1, folderOrg1, true)
	types.SetPreferredOrgAndOrgSetByUser(conf, folderPath2, folderOrg2, true)

	return folderPath1, folderPath2, globalOrg, folderOrg1, folderOrg2
}

// SetupFolderWithOrg sets up a single folder with a specific organization.
func SetupFolderWithOrg(t *testing.T, engine workflow.Engine, orgUUID string) types.FilePath {
	t.Helper()

	folderPath := types.FilePath(t.TempDir())

	conf := engine.GetConfiguration()
	types.SetPreferredOrgAndOrgSetByUser(conf, folderPath, orgUUID, true)

	return folderPath
}

// SetupGlobalOrgOnly sets up only a global org (no folder-specific org).
func SetupGlobalOrgOnly(t *testing.T, engine workflow.Engine) (folderPath types.FilePath, globalOrg string) {
	t.Helper()

	globalOrg = "00000000-0000-0000-0000-000000000004"
	config.SetOrganization(engine.GetConfiguration(), globalOrg)

	folderPath = types.FilePath(t.TempDir())

	return folderPath, globalOrg
}

// sanitizeTempPattern mirrors the pattern sanitisation from the Go testing library.
func sanitizeTempPattern(name string) string {
	const maxLen = 64
	if len(name) > maxLen {
		name = name[:maxLen]
	}
	const allowed = "!#$%&()+,-.=@^_{}~ "
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune(allowed, r) {
			return r
		}
		return -1
	}, name)
}

// TempDirWithRetry creates a temporary directory and registers a cleanup with retry logic.
func TempDirWithRetry(t *testing.T) string {
	t.Helper()
	pattern := sanitizeTempPattern(t.Name())
	dir, err := os.MkdirTemp("", pattern) //nolint:usetesting // intentionally avoiding t.TempDir() whose non-retryable cleanup fails on Windows
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		const maxAttempts = 5
		for i := 0; i < maxAttempts; i++ {
			err := os.RemoveAll(dir)
			if err == nil {
				return
			}
			if i < maxAttempts-1 && runtime.GOOS == "windows" {
				time.Sleep(time.Duration(i+1) * 500 * time.Millisecond)
			}
		}
		t.Logf("TempDirWithRetry: could not remove %s after %d attempts", dir, maxAttempts)
	})
	return dir
}
