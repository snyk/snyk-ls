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

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/server"
	"github.com/go-git/go-git/v5"
	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/workflow"
	sglsp "github.com/sourcegraph/go-lsp"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/application/di"
	"github.com/snyk/snyk-ls/benchmark"
	"github.com/snyk/snyk-ls/domain/ide/hover"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/infrastructure/cli/install"
	"github.com/snyk/snyk-ls/infrastructure/code"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/internal/folderconfig"
	"github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
)

// codeAPISem limits the number of tests that concurrently use the Snyk Code API
// within a single shard. Capacity 1 serializes Code scans within a shard to prevent
// context cancellation races under high parallel load.
var codeAPISem = make(chan struct{}, 1)

// acquireCodeAPISlot acquires a slot in the Code API semaphore and releases it
// via t.Cleanup. Call this at the start of any test that triggers a Snyk Code scan.
func acquireCodeAPISlot(t *testing.T) {
	t.Helper()
	codeAPISem <- struct{}{}
	t.Cleanup(func() { <-codeAPISem })
}

func Test_SmokeInstanceTest(t *testing.T) {
	// Note: t.Parallel() omitted — this test holds the Code API semaphore slot for
	// up to maxIntegTestDuration while waiting for scans; running it in parallel
	// starves Test_SmokeUncFilePath on Windows (which also needs the slot).
	endpoint := os.Getenv("SNYK_API")
	if endpoint == "" {
		endpoint = "https://api.snyk.io"
	}
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	ossFile := "package.json"
	codeFile := "app.js"
	runSmokeTest(t, engine, tokenService, testsupport.NodejsGoof, "0336589", ossFile, codeFile, true, endpoint, product.ProductOpenSource, product.ProductCode)
}

func Test_SmokeWorkspaceScan(t *testing.T) {
	t.Parallel()
	ossFile := "package.json"
	iacFile := "main.tf"
	codeFile := "app.js"

	type test struct {
		name                 string
		repo                 string
		commit               string
		file1                string
		file2                string
		useConsistentIgnores bool
		hasVulns             bool
		products             []product.Product
	}

	tests := []test{
		{
			name:                 "OSS_and_Code",
			repo:                 testsupport.NodejsGoof,
			commit:               "0336589",
			file1:                ossFile,
			file2:                codeFile,
			useConsistentIgnores: false,
			hasVulns:             true,
			products:             []product.Product{product.ProductOpenSource, product.ProductCode},
		},
		{
			name:                 "OSS_and_Code (PHP Goof)",
			repo:                 "https://github.com/snyk-labs/php-goof.git",
			commit:               "",
			file1:                "composer.json",
			file2:                "index.php",
			useConsistentIgnores: false,
			hasVulns:             true,
			products:             []product.Product{product.ProductOpenSource, product.ProductCode},
		},
		{
			name:                 "OSS_and_Code_with_consistent_ignores",
			repo:                 testsupport.NodejsGoof,
			commit:               "0336589",
			file1:                ossFile,
			file2:                codeFile,
			useConsistentIgnores: true,
			hasVulns:             true,
			products:             []product.Product{product.ProductOpenSource, product.ProductCode},
		},
		{
			name:                 "IaC_and_Code",
			repo:                 "https://github.com/deepcodeg/snykcon-goof.git",
			commit:               "eba8407",
			file1:                iacFile,
			file2:                codeFile,
			useConsistentIgnores: false,
			hasVulns:             true,
			products:             []product.Product{product.ProductInfrastructureAsCode, product.ProductCode},
		},
		{
			name:                 "Code_without_vulns",
			repo:                 "https://github.com/imagec/simple-repo",
			commit:               "75bcc55",
			file1:                "",
			file2:                "providers.tf",
			useConsistentIgnores: false,
			hasVulns:             false,
			products:             []product.Product{product.ProductCode},
		},
		{
			name:                 "IaC_and_Code_with_consistent_ignores",
			repo:                 "https://github.com/deepcodeg/snykcon-goof.git",
			commit:               "eba8407",
			file1:                iacFile,
			file2:                codeFile,
			useConsistentIgnores: true,
			hasVulns:             true,
			products:             []product.Product{product.ProductInfrastructureAsCode, product.ProductCode},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tokenSecretName := ""
			if tc.useConsistentIgnores {
				tokenSecretName = "SNYK_TOKEN_CONSISTENT_IGNORES"
			}

			engine, tokenService := testutil.SmokeTestWithEngine(t, tokenSecretName, "SMOKE_SHARD_1")
			runSmokeTest(t, engine, tokenService, tc.repo, tc.commit, tc.file1, tc.file2, tc.hasVulns, "", tc.products...)
		})
	}
}

func Test_SmokePreScanCommand(t *testing.T) {
	t.Parallel()
	t.Run("executes pre scan command if configured", func(t *testing.T) {
		t.Parallel()
		testsupport.NotOnWindows(t, "we can enable windows if we have the correct error message")
		engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
		loc, jsonRpcRecorder, _ := setupServer(t, engine, tokenService, WithRealDI())
		enableOnlyProducts(t, engine, product.ProductOpenSource)

		repo := initLocalFixtureRepoFromTestdata(t, []string{
			"smokefix/oss/package.json",
			"smokefix/oss/package-lock.json",
		})

		initParams := prepareInitParams(t, repo, engine)

		// Pass ScanCommandConfig via LspFolderConfig in initParams
		script := "/path/to/script"
		initParams.InitializationOptions.FolderConfigs = []types.LspFolderConfig{
			{
				FolderPath: repo,
				Settings: map[string]*types.ConfigSetting{
					types.SettingSnykOssEnabled: {Value: true, Changed: true},
					types.SettingScanCommandConfig: {Value: map[product.Product]types.ScanCommandConfig{
						product.ProductOpenSource: {
							PreScanOnlyReferenceFolder: false,
							PreScanCommand:             script,
						},
					}, Changed: true},
				},
			},
		}

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		assert.Eventuallyf(t, func() bool {
			notifications := jsonRpcRecorder.FindNotificationsByMethod("$/snyk.scan")
			if len(notifications) == 0 {
				return false
			}

			for _, n := range notifications {
				var scanParams types.SnykScanParams
				_ = n.UnmarshalParams(&scanParams)
				if scanParams.Product != product.ProductOpenSource.ToProductCodename() ||
					scanParams.FolderPath != repo || scanParams.Status != "error" {
					continue
				}
				// TODO: check right scan state and summary is sent
				return strings.Contains(scanParams.PresentableError.ErrorMessage, "fork/exec")
			}

			return false
		}, time.Minute, time.Millisecond, "expected scan command to fail")
	})
}

func Test_SmokeIssueCaching(t *testing.T) {
	t.Parallel()
	testsupport.NotOnWindows(t, "git clone does not work here. dunno why. ") // FIXME
	t.Run("adds issues to cache correctly", func(t *testing.T) {
		t.Parallel()
		acquireCodeAPISlot(t)
		engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_1")
		loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
		enableOnlyProducts(t, engine, product.ProductOpenSource, product.ProductCode)

		cloneTargetDirGoof := setupRepoAndInitialize(t, testsupport.NodejsGoof, "0336589", "package.json", loc, engine, tokenService, deps)
		cloneTargetDirGoofString := (string)(cloneTargetDirGoof)
		folderGoof := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(cloneTargetDirGoof)
		folderGoofIssueProvider, ok := folderGoof.(snyk.IssueProvider)
		require.Truef(t, ok, "Expected to find snyk issue provider")

		// wait till the whole workspace is scanned
		require.Eventually(t, func() bool {
			return folderGoof != nil && folderGoof.IsScanned()
		}, maxIntegTestDuration, time.Millisecond)

		ossIssuesForFile := folderGoofIssueProvider.IssuesForFile(types.FilePath(filepath.Join(cloneTargetDirGoofString, "package.json")))
		require.Greater(t, len(ossIssuesForFile), 1) // 108 is the number of issues in the package.json file as of now

		var codeIssuesForFile []types.Issue

		require.Eventually(t, func() bool {
			codeIssuesForFile = folderGoofIssueProvider.IssuesForFile(types.FilePath(filepath.Join(cloneTargetDirGoofString, "app.js")))
			return len(codeIssuesForFile) > 1
		}, maxIntegTestDuration, time.Millisecond)

		checkDiagnosticPublishingForCachingSmokeTest(t, jsonRPCRecorder, 1, 1, engine)

		jsonRPCRecorder.ClearNotifications()
		jsonRPCRecorder.ClearCallbacks()

		// add a minimal local fixture as second workspace folder
		if runtime.GOOS == "windows" {
			config.SetupLogging(engine, tokenService, nil)
			config.SetLogLevel(zerolog.TraceLevel.String())
		}

		folderTwo := addSecondFolderAsWorkspaceFolder(t, loc, engine)

		// scan both created folders
		_, err := loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
			Command:   "snyk.workspaceFolder.scan",
			Arguments: []any{folderGoof.Path()},
		})

		require.NoError(t, err)

		_, err = loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
			Command:   "snyk.workspaceFolder.scan",
			Arguments: []any{folderTwo.Path()},
		})

		require.NoError(t, err)

		// wait till both folders are scanned
		require.Eventually(t, func() bool {
			return folderGoof != nil && folderGoof.IsScanned() && folderTwo != nil && folderTwo.IsScanned()
		}, maxIntegTestDuration, time.Millisecond, "both folders should complete scanning")

		var ossIssuesForFileSecondScan []types.Issue
		require.Eventually(t, func() bool {
			ossIssuesForFileSecondScan = folderGoofIssueProvider.IssuesForFile(types.FilePath(filepath.Join(cloneTargetDirGoofString, "package.json")))
			return len(ossIssuesForFileSecondScan) == len(ossIssuesForFile)
		}, time.Minute, time.Millisecond)

		var codeIssuesForFileSecondScan []types.Issue
		require.Eventually(t, func() bool {
			codeIssuesForFileSecondScan = folderGoofIssueProvider.IssuesForFile(types.FilePath(filepath.Join(cloneTargetDirGoofString, "app.js")))
			return len(codeIssuesForFileSecondScan) == len(codeIssuesForFile)
		}, time.Minute, time.Millisecond)

		// Phase 2 publishes (after ClearNotifications):
		//   * goof rescan publishes goof/package.json (OSS) and goof/app.js (Code).
		//   * second folder OSS scan errors out (no package.json), so no extra publish.
		//   * second folder has no app.js, so its Code scan does not publish app.js.
		//   * second folder MUST NOT publish empty diagnostics for goof's paths (would wipe goof's
		//     just-published issues in the IDE — this is the cross-folder leak we explicitly fixed).
		checkDiagnosticPublishingForCachingSmokeTest(t, jsonRPCRecorder, 1, 1, engine)
		checkScanResultsPublishingForCachingSmokeTest(t, jsonRPCRecorder, folderTwo, folderGoof, engine)
		waitForDeltaScan(t, deps.ScanStateAggregator)
	})

	t.Run("clears issues from cache correctly", func(t *testing.T) {
		t.Parallel()
		acquireCodeAPISlot(t)
		engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_1")
		loc, jsonRPCRecorder, deps2 := setupServer(t, engine, tokenService, WithRealDI())
		enableOnlyProducts(t, engine, product.ProductOpenSource, product.ProductCode)

		cloneTargetDirGoof := setupRepoAndInitialize(t, testsupport.NodejsGoof, "0336589", "package.json", loc, engine, tokenService, deps2)
		folderGoof := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(cloneTargetDirGoof)
		folderGoofIssueProvider, ok := folderGoof.(snyk.IssueProvider)
		require.Truef(t, ok, "Expected to find snyk issue provider")

		// wait till the whole workspace is scanned
		assert.Eventually(t, func() bool {
			return folderGoof != nil && folderGoof.IsScanned()
		}, maxIntegTestDuration, time.Millisecond)

		ossFilePath := "package.json"
		cloneTargetDirGoofString := (string)(cloneTargetDirGoof)
		ossIssuesForFile := folderGoofIssueProvider.IssuesForFile(types.FilePath(filepath.Join(cloneTargetDirGoofString, ossFilePath)))
		require.Greater(t, len(ossIssuesForFile), 1) // 108 is the number of issues in the package.json file as of now
		codeFilePath := "app.js"
		codeIssuesForFile := folderGoofIssueProvider.IssuesForFile(types.FilePath(filepath.Join(cloneTargetDirGoofString, codeFilePath)))
		require.Greater(t, len(codeIssuesForFile), 1) // 5 is the number of issues in the app.js file as of now
		checkDiagnosticPublishingForCachingSmokeTest(t, jsonRPCRecorder, 1, 1, engine)
		require.Greater(t, len(folderGoofIssueProvider.Issues()), 0)
		jsonRPCRecorder.ClearNotifications()
		jsonRPCRecorder.ClearCallbacks()

		folderGoof.Clear()

		// check issues deleted
		require.Empty(t, folderGoofIssueProvider.Issues())

		// check hovers deleted
		response, err := loc.Client.Call(t.Context(), "textDocument/hover", hover.Params{
			TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(types.FilePath(filepath.Join(string(folderGoof.Path()), ossFilePath)))},
			// at that file position, there should be a hover normally
			Position: sglsp.Position{Line: 27, Character: 20},
		})
		require.NoError(t, err)
		var emptyHover hover.Result
		require.NoError(t, response.UnmarshalResult(&emptyHover))
		require.Empty(t, emptyHover.Contents.Value)
		waitForDeltaScan(t, deps2.ScanStateAggregator)
	})
}

func Test_SmokeExecuteCLICommand(t *testing.T) {
	t.Parallel()
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	repoTempDir := types.FilePath(testutil.TempDirWithRetry(t))
	loc, _, deps := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductOpenSource)

	cloneTargetDirGoof := setupRepoAndInitializeInDir(t, repoTempDir, testsupport.NodejsGoof, "0336589", loc, engine, tokenService, deps)
	folderGoof := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(cloneTargetDirGoof)

	// wait till the whole workspace is scanned
	assert.Eventually(t, func() bool {
		return folderGoof != nil && folderGoof.IsScanned()
	}, maxIntegTestDuration, time.Millisecond)

	// execute scan cli command
	response, err := loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.ExecuteCLICommand,
		Arguments: []any{string(folderGoof.Path()), "test", "--json"},
	})
	require.NoError(t, err)

	var resp map[string]any
	err = response.UnmarshalResult(&resp)
	require.NoError(t, err)

	require.NotEmpty(t, resp)
	require.Equal(t, float64(1), resp["exitCode"])
	require.NotEmpty(t, resp["stdOut"])
}

func Test_SmokeLegacyRoutingUnmanagedWithRiskScore(t *testing.T) {
	t.Parallel()
	engine, tokenService := testutil.SmokeTestWithEngine(t, tokenSecretNameForRiskScore, "SMOKE_SHARD_1")
	loc, jsonRpcRecorder, _ := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductOpenSource)

	repo, err := folderconfig.SetupCustomTestRepo(t, types.FilePath(t.TempDir()), testsupport.CGoof, "", engine.GetLogger(), false)
	require.NoError(t, err)
	require.NotEmpty(t, repo)

	initParams := prepareInitParams(t, repo, engine)

	initParams.InitializationOptions.FolderConfigs = []types.LspFolderConfig{
		{
			FolderPath: repo,
			Settings: map[string]*types.ConfigSetting{
				types.SettingAdditionalParameters: {Value: []string{"--unmanaged"}, Changed: true},
			},
		},
	}

	ensureInitialized(t, engine, tokenService, loc, initParams, func(eng workflow.Engine) {
		fc := &types.FolderConfig{
			FolderPath:     repo,
			ConfigResolver: testutil.DefaultConfigResolver(eng),
		}
		fc.ConfigResolver = types.NewMinimalConfigResolver(eng.GetConfiguration())
		engineConfig := eng.GetConfiguration()
		fp := string(types.PathKey(repo))
		engineConfig.Set(configresolver.UserFolderKey(fp, types.SettingAdditionalParameters), &configresolver.LocalConfigField{Value: []string{"--unmanaged"}, Changed: true})
		fc.SetFeatureFlag(featureflag.UseExperimentalRiskScoreInCLI, true) // The one we actually use.
	})

	assert.Eventuallyf(t, func() bool {
		notifications := jsonRpcRecorder.FindNotificationsByMethod("$/snyk.scan")
		for _, n := range notifications {
			var scanParams types.SnykScanParams
			_ = n.UnmarshalParams(&scanParams)
			if scanParams.Product == product.ProductOpenSource.ToProductCodename() &&
				scanParams.FolderPath == repo &&
				scanParams.Status == types.Success {
				return true
			}
		}
		return false
	}, maxIntegTestDuration, time.Millisecond, "expected OSS scan to succeed via legacy routing with --unmanaged despite risk score FF")
}

// addSecondFolderAsWorkspaceFolder adds a minimal local git repo as a second workspace folder.
// It replaces the former juice-shop GitHub clone which was slow (large repo + full Code scan).
// The local repo has one JS file with a code injection that Snyk Code detects, no package.json
// so OSS errors quickly, and no app.js so it cannot interfere with goof's diagnostic counts.
func addSecondFolderAsWorkspaceFolder(t *testing.T, loc server.Local, engine workflow.Engine) types.Folder {
	t.Helper()
	dir := initLocalFixtureRepoFromTestdata(t, []string{"smokefix/code/vuln.js"})

	lspFolder := types.WorkspaceFolder{Uri: uri.PathToUri(dir), Name: "mini-fixture"}
	addWorkSpaceFolder(t, loc, lspFolder)

	folder := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(dir)
	require.NotNil(t, folder)
	return folder
}

// initLocalFixtureRepoFromTestdata creates a temporary git repo seeded with files copied from
// application/server/testdata/<srcRel> entries and returns its path. The repo is initialized
// with --initial-branch=main, gpg signing disabled, and a sanitized env (no GIT_DIR/GIT_*
// inheritance) so it never operates on the surrounding worktree.
//
// Each srcRel is a path relative to the testdata directory; the basename is preserved at the
// destination root.
func initLocalFixtureRepoFromTestdata(t *testing.T, srcRels []string) types.FilePath {
	t.Helper()
	files := make(map[string][]byte, len(srcRels))
	for _, srcRel := range srcRels {
		content, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(srcRel)))
		require.NoErrorf(t, err, "read testdata fixture %s", srcRel)
		files[filepath.Base(srcRel)] = content
	}
	return initLocalFixtureRepo(t, files)
}

// initLocalFixtureRepo creates a temporary git repo seeded with the given file contents and
// returns its path. Use initLocalFixtureRepoFromTestdata when source files live under
// testdata/; pass inline content here only for ad-hoc snippets.
func initLocalFixtureRepo(t *testing.T, files map[string][]byte) types.FilePath {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0600))
	}
	gitCmd := func(args ...string) *exec.Cmd {
		cmd := exec.Command("git", testsupport.GitUnsigned(args...)...)
		cmd.Dir = dir
		cmd.Env = testsupport.GitEnvWithoutInheritedRepoConfig(os.Environ())
		return cmd
	}
	for _, args := range [][]string{
		{"init", "--initial-branch=main"},
		{"add", "."},
	} {
		out, err := gitCmd(args...).CombinedOutput()
		require.NoErrorf(t, err, "git %v: %s", args, out)
	}
	commit := gitCmd("commit", "-m", "init")
	commit.Env = append(commit.Env,
		"GIT_AUTHOR_NAME=Snyk LS Test",
		"GIT_AUTHOR_EMAIL=snyk-ls-test@example.invalid",
		"GIT_COMMITTER_NAME=Snyk LS Test",
		"GIT_COMMITTER_EMAIL=snyk-ls-test@example.invalid",
	)
	out, err := commit.CombinedOutput()
	require.NoErrorf(t, err, "git commit: %s", out)
	return types.FilePath(dir)
}

// check that $/snyk.scan messages are sent
// check that they only contain issues that belong to the scanned folder
func checkScanResultsPublishingForCachingSmokeTest(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, folderTwo types.Folder, folderGoof types.Folder, engine workflow.Engine) {
	t.Helper()

	require.Eventually(t, func() bool {
		notifications := jsonRPCRecorder.FindNotificationsByMethod("$/snyk.scan")
		scanResultCodeTwoFound := false
		onlyIssuesForTwo := false
		scanResultCodeGoofFound := false
		onlyIssuesForGoof := false

		for _, notification := range notifications {
			var scanResult types.SnykScanParams
			require.NoError(t, json.Unmarshal([]byte(notification.ParamString()), &scanResult))
			if scanResult.Status != types.Success {
				continue
			}
			if scanResult.Product == product.ProductCode.ToProductCodename() {
				switch scanResult.FolderPath {
				case folderGoof.Path():
					issueList := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductCode, scanResult.FolderPath)
					scanResultCodeGoofFound = true
					onlyIssuesForGoof = true
					for _, issue := range issueList {
						onlyIssuesForGoof = onlyIssuesForGoof && folderGoof.Contains(issue.FilePath)
					}
				case folderTwo.Path():
					issueList := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductCode, scanResult.FolderPath)
					scanResultCodeTwoFound = true
					onlyIssuesForTwo = true
					for _, issue := range issueList {
						onlyIssuesForTwo = onlyIssuesForTwo && folderTwo.Contains(issue.FilePath)
					}
				default:
					t.FailNow()
				}
			}
		}
		engine.GetLogger().Debug().Bool("scanResultCodeGoofFound", scanResultCodeGoofFound).Send()
		engine.GetLogger().Debug().Bool("scanResultCodeTwoFound", scanResultCodeTwoFound).Send()
		engine.GetLogger().Debug().Bool("onlyIssuesForGoof", onlyIssuesForGoof).Send()
		engine.GetLogger().Debug().Bool("onlyIssuesForTwo", onlyIssuesForTwo).Send()
		return scanResultCodeGoofFound &&
			scanResultCodeTwoFound &&
			onlyIssuesForGoof &&
			onlyIssuesForTwo
	}, time.Second*5, time.Millisecond)
}

// check that notifications are sent
func checkDiagnosticPublishingForCachingSmokeTest(
	t *testing.T,
	jsonRPCRecorder *testsupport.JsonRPCRecorder,
	expectedCode, expectedOSS int,
	engine workflow.Engine,
) {
	t.Helper()
	require.Eventually(t, func() bool {
		notifications := jsonRPCRecorder.FindNotificationsByMethod("textDocument/publishDiagnostics")
		appJsCount := 0
		packageJsonCount := 0

		for _, notification := range notifications {
			var param types.PublishDiagnosticsParams
			err := json.Unmarshal([]byte(notification.ParamString()), &param)
			if err != nil {
				engine.GetLogger().Warn().Err(err).Msg("failed to unmarshal publishDiagnostics notification")
				continue
			}
			if filepath.Base(string(uri.PathFromUri(param.URI))) == "package.json" {
				packageJsonCount++
			}
			if filepath.Base(string(uri.PathFromUri(param.URI))) == "app.js" {
				appJsCount++
			}
		}
		engine.GetLogger().Debug().Int("appJsCount", appJsCount).Send()
		engine.GetLogger().Debug().Int("packageJsonCount", packageJsonCount).Send()
		result := appJsCount >= expectedCode &&
			packageJsonCount >= expectedOSS

		return result
	}, time.Second*600, time.Millisecond)
}

func runSmokeTest(t *testing.T, engine workflow.Engine, tokenService *config.TokenServiceImpl, repo string, commit string, file1 string, file2 string, hasVulns bool, endpoint string, products ...product.Product) {
	t.Helper()
	acquireCodeAPISlot(t)
	// Allocate temp dir BEFORE setupServer so t.Cleanup LIFO order ensures
	// the server shuts down before the temp dir is removed (fixes Windows file locking).
	// TempDirWithRetry adds retry logic for os.RemoveAll to handle lingering file locks.
	repoTempDir := types.FilePath(testutil.TempDirWithRetry(t))
	// Build server options: always use real DI; pass the endpoint directly to the
	// per-server config via WithAPIEndpoint so parallel tests don't interfere with
	// each other through os.Setenv. Empty or "/v1" endpoints are no-ops (engine
	// keeps whatever UpdateApiEndpointsOnConfig set as the default).
	serverOpts := []ServerTestOption{WithRealDI()}
	if endpoint != "" && endpoint != "/v1" {
		serverOpts = append(serverOpts, WithAPIEndpoint(endpoint))
	}
	loc, jsonRPCRecorder, smokeDeps := setupServer(t, engine, tokenService, serverOpts...)
	if len(products) == 0 {
		// Default mirrors the original all-enabled state. Secrets intentionally excluded:
		// its registered default is false and no callers in this suite require it.
		products = []product.Product{product.ProductCode, product.ProductOpenSource, product.ProductInfrastructureAsCode}
	}
	enableOnlyProducts(t, engine, products...)

	cloneTargetDir := setupRepoAndInitializeInDir(t, repoTempDir, repo, commit, loc, engine, tokenService, smokeDeps)
	cloneTargetDirString := (string)(cloneTargetDir)

	waitForScan(t, cloneTargetDirString, engine)

	assert.Eventuallyf(t, func() bool {
		notifications := jsonRPCRecorder.FindNotificationsByMethod("$/snyk.configuration")
		return receivedFolderConfigNotification(t, notifications, cloneTargetDir)
	}, time.Second*5, time.Millisecond, "did not receive folder configs in $/snyk.configuration")

	var testPath types.FilePath

	// ------------------------------------------------------
	// check snyk open source diagnostics (file1)
	// ------------------------------------------------------
	if file1 != "" {
		testPath = types.FilePath(filepath.Join(cloneTargetDirString, file1))
		waitForNetwork(engine)
		textDocumentDidSave(t, &loc, testPath)
		// serve diagnostics from file scan
		require.Eventually(t, checkForPublishedDiagnostics(t, engine, testPath, -1, jsonRPCRecorder), maxIntegTestDuration, time.Millisecond,
			"Diagnostics not published for file %s", file1)
	}

	jsonRPCRecorder.ClearNotifications()

	// ------------------------------------------------------
	// check snyk code diagnostics (file2)
	// ------------------------------------------------------
	testPath = types.FilePath(filepath.Join(cloneTargetDirString, file2))
	waitForNetwork(engine)
	textDocumentDidSave(t, &loc, testPath)
	// Check scan completed successfully
	checkForScanParams(t, jsonRPCRecorder, cloneTargetDirString, product.ProductCode)
	if hasVulns {
		require.Eventually(t, checkForPublishedDiagnostics(t, engine, testPath, -1, jsonRPCRecorder), maxIntegTestDuration, time.Millisecond,
			"Diagnostics not published for file %s", file2)
		issueList := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductCode, cloneTargetDir)

		// check for autofix diff on mt-us
		checkAutofixDiffs(t, engine, issueList, loc, jsonRPCRecorder)
	}

	checkFeatureFlagStatus(t, engine, &loc)

	// check we only have one quickfix action in open source per line
	if types.GetGlobalBool(engine.GetConfiguration(), types.SettingSnykOssEnabled) {
		checkOnlyOneQuickFixCodeAction(t, jsonRPCRecorder, cloneTargetDirString, loc)
		checkOnlyOneCodeLens(t, jsonRPCRecorder, cloneTargetDirString, loc)
	}
	waitForDeltaScan(t, smokeDeps.ScanStateAggregator)
}

func receivedFolderConfigNotification(t *testing.T, notifications []jrpc2.Request, cloneTargetDir types.FilePath) bool {
	t.Helper()
	for _, notification := range notifications {
		var configParam types.LspConfigurationParam
		err := notification.UnmarshalParams(&configParam)
		require.NoError(t, err)

		for _, folderConfig := range configParam.FolderConfigs {
			if folderConfig.Settings[types.SettingBaseBranch] == nil ||
				folderConfig.Settings[types.SettingLocalBranches] == nil {
				return false
			}
			assert.NotEmpty(t, folderConfig.Settings[types.SettingBaseBranch].Value)
			assert.NotEmpty(t, folderConfig.Settings[types.SettingLocalBranches].Value)

			normalizedCloneTargetDir := types.PathKey(cloneTargetDir)
			if folderConfig.FolderPath == normalizedCloneTargetDir {
				return true
			}
		}
	}
	return false
}

var (
	// now register it with the engine
	depGraphWorkFlowID = workflow.NewWorkflowIdentifier("depgraph")
	depGraphDataID     = workflow.NewTypeIdentifier(depGraphWorkFlowID, "depgraph")
)

// substituteDepGraphFlow generate depgraph. necessary, as depgraph workflow needs legacycli workflow which
// does not work without the TypeScript CLI
func substituteDepGraphFlow(t *testing.T, engine workflow.Engine, cloneTargetDirString, displayTargetFile string) {
	t.Helper()

	flagset := workflow.ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	callback := func(invocation workflow.InvocationContext, workflowInputData []workflow.Data) ([]workflow.Data, error) {
		cmd := exec.CommandContext(t.Context(), types.GetGlobalString(engine.GetConfiguration(), types.SettingCliPath), "depgraph")
		cmd.Dir = cloneTargetDirString
		cmd.Env = os.Environ()
		depGraphJson, err := cmd.Output()
		if err != nil {
			// Return error instead of t.Fatalf: this callback runs in a background scanner goroutine
			// that can outlive the test. Since Go 1.24, calling t.Fatal from such a goroutine panics
			// the entire test binary with "Fail in goroutine after TestX has completed".
			return nil, fmt.Errorf("couldn't retrieve the depgraph: %w", err)
		}
		depGraphData := workflow.NewData(depGraphDataID, "application/json", depGraphJson)
		normalisedTargetFile := strings.TrimSpace(displayTargetFile)
		depGraphData.SetMetaData("Content-Location", normalisedTargetFile)
		depGraphData.SetMetaData("normalisedTargetFile", normalisedTargetFile) // Required for cli-extension-os-flow

		return []workflow.Data{depGraphData}, nil
	}

	_, err := engine.Register(depGraphWorkFlowID, flagset, callback)
	require.NoError(t, err)
}

func waitForNetwork(engine workflow.Engine) {
	for engine.GetConfiguration().GetBool(types.SettingOffline) {
		time.Sleep(5 * time.Second)
	}
}

func newFileInCurrentDir(t *testing.T, cloneTargetDir string, fileName string, content string) {
	t.Helper()

	testFile := filepath.Join(cloneTargetDir, fileName)
	err := os.WriteFile(testFile, []byte(content), 0o600)
	assert.NoError(t, err)
}

func checkOnlyOneQuickFixCodeAction(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, cloneTargetDir string, loc server.Local) {
	t.Helper()
	if !strings.HasSuffix(t.Name(), "OSS_and_Code") {
		return
	}
	checkForScanParams(t, jsonRPCRecorder, cloneTargetDir, product.ProductOpenSource)

	var lastIssues atomic.Value
	ok := assert.Eventually(t, func() bool {
		issueList := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductOpenSource, types.FilePath(cloneTargetDir))
		lastIssues.Store(issueList)
		return verifyQuickFixActions(t, issueList, loc)
	}, 2*time.Minute, time.Millisecond, "expected quickfix code actions with correct singular/plural issue counts")
	if !ok {
		issueList, _ := lastIssues.Load().([]types.ScanIssue)
		t.Logf("last quickfix state: %s", summarizeQuickFixes(t, issueList, loc))
	}
}

func summarizeQuickFixes(t *testing.T, issueList []types.ScanIssue, loc server.Local) string {
	t.Helper()
	issuesPerLine := map[int]int{}
	upgradeTitles := map[string]int{}
	for _, issue := range issueList {
		issuesPerLine[issue.Range.Start.Line]++
		for _, title := range upgradeTitlesForIssue(t, issue, loc) {
			upgradeTitles[fmt.Sprintf("line %d: %s", issue.Range.Start.Line, title)]++
		}
	}
	return fmt.Sprintf("issues=%d issuesPerLine=%v upgradeTitles=%v", len(issueList), issuesPerLine, upgradeTitles)
}

func upgradeTitlesForIssue(t *testing.T, issue types.ScanIssue, loc server.Local) []string {
	t.Helper()
	response, err := loc.Client.Call(t.Context(), "textDocument/codeAction", sglsp.CodeActionParams{
		TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(issue.FilePath)},
		Range:        issue.Range,
	})
	if err != nil {
		return nil
	}
	var actions []types.LSPCodeAction
	if err = response.UnmarshalResult(&actions); err != nil {
		return nil
	}
	var titles []string
	for _, action := range actions {
		if strings.Contains(action.Title, "Upgrade to") {
			titles = append(titles, action.Title)
		}
	}
	return titles
}

var upgradeFixCountPattern = regexp.MustCompile(`and fix (\d+) (issues?)(?: \(\d+ unfixable\))?$`)

// verifyQuickFixActions requires every "Upgrade to" quickfix to use the singular for one issue and the plural
// otherwise, at most one such quickfix per issue, and an upgrade quickfix on line 19 (cfenv) and line 46 (tap).
func verifyQuickFixActions(t *testing.T, issueList []types.ScanIssue, loc server.Local) bool {
	t.Helper()
	upgradeFound := map[int]bool{19: false, 46: false}
	for _, issue := range issueList {
		titles := upgradeTitlesForIssue(t, issue, loc)
		if len(titles) > 1 {
			return false
		}
		for _, title := range titles {
			match := upgradeFixCountPattern.FindStringSubmatch(title)
			if match == nil {
				return false
			}
			fixable, err := strconv.Atoi(match[1])
			if err != nil || (fixable > 1) != (match[2] == "issues") {
				return false
			}
			if _, required := upgradeFound[issue.Range.Start.Line]; required {
				upgradeFound[issue.Range.Start.Line] = true
			}
		}
	}
	for _, found := range upgradeFound {
		if !found {
			return false
		}
	}
	return true
}

func checkOnlyOneCodeLens(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, cloneTargetDir string, loc server.Local) {
	t.Helper()
	if !strings.HasSuffix(t.Name(), "OSS_and_Code") {
		return
	}
	checkForScanParams(t, jsonRPCRecorder, cloneTargetDir, product.ProductOpenSource)
	issueList := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductOpenSource, types.FilePath(cloneTargetDir))

	atLeastOneOneIssueWithCodeLensFound := false
	for _, issue := range issueList {
		params := sglsp.CodeLensParams{
			TextDocument: sglsp.TextDocumentIdentifier{
				URI: uri.PathToUri(issue.FilePath),
			},
		}
		response, err := loc.Client.Call(t.Context(), "textDocument/codeLens", params)
		assert.NoError(t, err)
		var lenses []sglsp.CodeLens
		err = response.UnmarshalResult(&lenses)
		assert.NoError(t, err)

		lensCount := 0
		for _, lens := range lenses {
			if lensCount > 1 {
				t.FailNow()
			}
			if issue.Range.Start.Line == lens.Range.Start.Line {
				lensCount++
				atLeastOneOneIssueWithCodeLensFound = true
			}
			// "cfenv": "^1.0.4", 1 fixable issue
			if lens.Range.Start.Line == 19 {
				assert.Contains(t, lens.Command.Title, "and fix ")
			}

			// "tap": "^11.1.3", 12 fixable, 11 unfixable
			if lens.Range.Start.Line == 46 {
				assert.Contains(t, lens.Command.Title, "and fix ")
				assert.Contains(t, lens.Command.Title, " issues")
			}
		}
	}
	assert.Truef(t, atLeastOneOneIssueWithCodeLensFound, "expected to find at least one code lens")
}

func waitForScan(t *testing.T, cloneTargetDir string, engine workflow.Engine) {
	t.Helper()
	waitUntilWorkspaceFolderScanned(t, cloneTargetDir, engine, maxIntegTestDuration, false)
}

// waitUntilWorkspaceFolderScanned waits until the workspace folder for cloneTargetDir is scanned.
// If hardFail is true, uses require.Eventually (stops the test); otherwise assert.Eventually (legacy smoke behavior).
func waitUntilWorkspaceFolderScanned(t *testing.T, cloneTargetDir string, engine workflow.Engine, maxWait time.Duration, hardFail bool) {
	t.Helper()
	cond := func() bool {
		f := config.GetWorkspace(engine.GetConfiguration()).GetFolderContaining(types.FilePath(cloneTargetDir))
		return f != nil && f.IsScanned()
	}
	if hardFail {
		require.Eventually(t, cond, maxWait, time.Millisecond,
			"workspace folder did not reach scanned state within %s", maxWait)
	} else {
		assert.Eventually(t, cond, maxWait, time.Millisecond)
	}
}

func waitForDeltaScan(t *testing.T, agg scanstates.Aggregator) {
	t.Helper()
	waitUntilDeltaScanComplete(t, agg, maxIntegTestDuration, false)
}

func waitUntilDeltaScanComplete(t *testing.T, agg scanstates.Aggregator, maxWait time.Duration, hardFail bool) {
	t.Helper()
	cond := func() bool {
		return agg.StateSnapshot().AllScansFinishedWorkingDirectory && agg.StateSnapshot().AllScansFinishedReference
	}
	if hardFail {
		require.Eventually(t, cond, maxWait, time.Millisecond,
			"delta/reference scans did not finish within %s", maxWait)
	} else {
		assert.Eventually(t, cond, maxWait, time.Millisecond)
	}
}

func checkForScanParams(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, cloneTargetDir string, p product.Product) {
	t.Helper()
	checkForScanParamsWithMaxWait(t, jsonRPCRecorder, cloneTargetDir, p, 5*time.Minute)
}

// checkForDeltaScanParams waits for both terminal $/snyk.scan notifications emitted by a
// delta-enabled folder scan (Pass 1 WorkingDirectory fail-open + Pass 2 Reference delta).
// Requires SettingScanNetNew=true on the folder/global configuration.
func checkForDeltaScanParams(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, cloneTargetDir string, p product.Product) {
	t.Helper()
	checkForCompletedScanParams(t, jsonRPCRecorder, cloneTargetDir, p, 5*time.Minute, 2)
}

// isTransientScanError reports whether the error message matches a known transient backend
// error that should not count as a test failure (rate-limits, temporary unavailability, etc.).
func isTransientScanError(errMsg string) bool {
	for _, pat := range []string{
		"Client request cannot be processed",
		"Too Many Requests",
		`"429"`, // HTTP 429 embedded in error strings, e.g.: unexpected response status "429"
	} {
		if strings.Contains(errMsg, pat) {
			return true
		}
	}
	return false
}

var errTransientScan = errors.New("transient scan error")

func checkForScanParamsWithMaxWait(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, cloneTargetDir string, p product.Product, maxWait time.Duration) {
	t.Helper()
	checkForCompletedScanParams(t, jsonRPCRecorder, cloneTargetDir, p, maxWait, 1)
}

func checkForCompletedScanParams(
	t *testing.T,
	jsonRPCRecorder *testsupport.JsonRPCRecorder,
	cloneTargetDir string,
	p product.Product,
	maxWait time.Duration,
	minCompletedScans int,
) {
	t.Helper()
	require.GreaterOrEqual(t, minCompletedScans, 1, "minCompletedScans must be >= 1")

	expectedFolderKey := types.PathKey(types.FilePath(cloneTargetDir))
	productCodename := p.ToProductCodename()

	var finalScanParams *types.SnykScanParams
	var unmarshalErr error
	require.Eventually(t, func() bool {
		params, err := findCompletedScanParams(jsonRPCRecorder, expectedFolderKey, productCodename, minCompletedScans)
		if err != nil || params != nil {
			finalScanParams = params
			unmarshalErr = err
			return true
		}
		return false
	}, maxWait, time.Millisecond, "Scan did not complete (%d required) for product %s in folder %s", minCompletedScans, productCodename, cloneTargetDir)

	require.NoError(t, unmarshalErr)
	err := validateCompletedScanParams(finalScanParams)
	if errors.Is(err, errTransientScan) {
		t.Skipf("skipping: %v", err)
	}
	require.NoError(t, err)
}

func findCompletedScanParams(
	jsonRPCRecorder *testsupport.JsonRPCRecorder,
	expectedFolderKey types.FilePath,
	productCodename string,
	minCompletedScans int,
) (*types.SnykScanParams, error) {
	notifications := jsonRPCRecorder.FindNotificationsByMethod("$/snyk.scan")
	completed := 0
	for _, n := range notifications {
		var scanParams types.SnykScanParams
		if err := n.UnmarshalParams(&scanParams); err != nil {
			return nil, fmt.Errorf("failed to unmarshal $/snyk.scan params: %w", err)
		}
		if scanParams.Product != productCodename ||
			types.PathKey(scanParams.FolderPath) != expectedFolderKey ||
			scanParams.Status == types.InProgress {
			continue
		}
		if scanParams.Status != types.Success {
			return &scanParams, nil
		}
		completed++
		if completed >= minCompletedScans {
			return &scanParams, nil
		}
	}
	return nil, nil
}

func validateCompletedScanParams(params *types.SnykScanParams) error {
	if params == nil {
		return errors.New("no scan notification received")
	}

	if params.Status == types.ErrorStatus {
		errMsg := ""
		if params.PresentableError != nil {
			errMsg = params.PresentableError.ErrorMessage
		}
		if isTransientScanError(errMsg) {
			return fmt.Errorf("%w: transient API error during %s scan in %s: %s",
				errTransientScan, params.Product, params.FolderPath, errMsg)
		}
		if params.PresentableError != nil {
			return fmt.Errorf("scan failed - Product: %s, Folder: %s, Error: %w",
				params.Product, params.FolderPath, *params.PresentableError)
		}
		return fmt.Errorf("scan failed - Product: %s, Folder: %s",
			params.Product, params.FolderPath)
	}

	if params.Status != types.Success {
		return fmt.Errorf("unexpected scan status: %s", params.Status)
	}

	return nil
}

func getIssueListFromPublishDiagnosticsNotification(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, p product.Product, folderPath types.FilePath) []types.ScanIssue {
	t.Helper()

	// A publishDiagnostics notification replaces, not adds to, the previously published
	// diagnostics for its URI (LSP spec) — only the latest notification per URI counts.
	latestByURI := make(map[sglsp.DocumentURI]types.PublishDiagnosticsParams)
	notifications := jsonRPCRecorder.FindNotificationsByMethod("textDocument/publishDiagnostics")
	for _, n := range notifications {
		diagnosticsParams := types.PublishDiagnosticsParams{}
		_ = n.UnmarshalParams(&diagnosticsParams)
		latestByURI[diagnosticsParams.URI] = diagnosticsParams
	}

	var issueList []types.ScanIssue
	for _, diagnosticsParams := range latestByURI {
		for _, diagnostic := range diagnosticsParams.Diagnostics {
			diagnosticCode, ok := diagnostic.Code.(string)
			if ok && diagnosticCode == "Snyk Error" {
				continue
			}
			if diagnostic.Source != string(p) || !uri.FolderContains(folderPath, uri.PathFromUri(diagnosticsParams.URI)) {
				continue
			}

			issueList = append(issueList, diagnostic.Data)
		}
	}
	return issueList
}

const deltaDiagnosticsDrainTimeout = 10 * time.Second

// assertDeltaNewIssuesInFile waits for delta-enriched diagnostics to drain and asserts that
// all remaining issues are marked IsNew and reported only for the expected file path.
func assertDeltaNewIssuesInFile(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, folderPath types.FilePath, expectedNewIssuePath string) {
	t.Helper()
	var matchedIssues []types.ScanIssue
	ok := assert.Eventually(t, func() bool {
		currentIssues := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductCode, folderPath)
		if len(currentIssues) == 0 {
			return false
		}
		for _, issue := range currentIssues {
			if !issue.IsNew {
				return false
			}
		}
		matchedIssues = currentIssues
		return true
	}, deltaDiagnosticsDrainTimeout, time.Millisecond)
	if !ok {
		finalIssues := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductCode, folderPath)
		assert.Fail(t, deltaDiagnosticsFailureMessage(finalIssues))
		return
	}

	for _, issue := range matchedIssues {
		issuePath := filepath.Clean(string(issue.FilePath))
		assert.Equal(t, expectedNewIssuePath, issuePath, "new issue filepath")
	}
}

func deltaDiagnosticsFailureMessage(issues []types.ScanIssue) string {
	if len(issues) == 0 {
		return "no diagnostics received"
	}
	hasNew := false
	hasStale := false
	for _, issue := range issues {
		if issue.IsNew {
			hasNew = true
		} else {
			hasStale = true
		}
	}
	if !hasNew {
		return "diagnostics received but no issues with IsNew=true"
	}
	if hasStale {
		return "diagnostics received with stale IsNew=false issues still present"
	}
	return "diagnostics did not settle within timeout"
}

func assertDeltaNoNewIssues(t *testing.T, jsonRPCRecorder *testsupport.JsonRPCRecorder, folderPath types.FilePath) {
	t.Helper()
	assert.Eventually(t, func() bool {
		issueList := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductCode, folderPath)
		return len(issueList) == 0
	}, deltaDiagnosticsDrainTimeout, time.Millisecond, "no issues expected, as delta and no new change")
}

func checkAutofixDiffs(t *testing.T, engine workflow.Engine, issueList []types.ScanIssue, loc server.Local, recorder *testsupport.JsonRPCRecorder) {
	t.Helper()
	if isNotStandardRegion(engine) {
		return
	}
	assert.Greater(t, len(issueList), 0)
	for _, issue := range issueList {
		codeIssueData, ok := issue.AdditionalData.(map[string]interface{})
		if !ok || codeIssueData["hasAIFix"] == false || codeIssueData["rule"] != "UseCsurfForExpress" {
			continue
		}
		waitForNetwork(engine)

		// Setup: prime AiFixHandler.currentIssueId for this issue before triggering the
		// async fix (see resetAiFixCacheIfDifferent in infrastructure/code/ai_fix_handler.go).
		_, err := loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
			Command:   types.GenerateIssueDescriptionCommand,
			Arguments: []any{issue.Id},
		})
		require.NoError(t, err)

		// Trigger the async autofix.
		_, err = loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
			Command:   types.CodeFixDiffsCommand,
			Arguments: []any{issue.Id},
		})
		assert.NoError(t, err)

		// Assert: don't check for all issues, just the first.
		assert.Eventuallyf(t, func() bool {
			notifications := recorder.FindCallbacksByMethod("window/showDocument")
			for _, notification := range notifications {
				if strings.Contains(notification.ParamString(), "snyk://") {
					return true
				}
			}
			return false
		}, 30*time.Second, time.Millisecond, "failed to get autofix diffs")

		// Assert the explanation passthrough from code-client-go reaches the client.
		checkAutofixExplanation(t, engine, loc, issue.Id)
		break
	}
}

// sectionShown reports whether the named section's outer tag carries a "show" class,
// i.e. the template rendered it visible rather than "hidden" - the same signal the
// client's own CSS relies on to reveal a section.
func sectionShown(htmlContent, sectionID string) bool {
	re := regexp.MustCompile(`id="` + regexp.QuoteMeta(sectionID) + `"[^>]*class="[^"]*\bshow\b[^"]*"`)
	return re.MatchString(htmlContent)
}

// sectionTagPresent reports whether the named section's opening tag carries the
// show/hidden toggle class sectionShown depends on - checking for either token, not
// just "show", since the section is still hidden at preflight time. Used as a preflight
// check so a template markup change fails fast with a clear message instead of a
// misleading timeout.
func sectionTagPresent(htmlContent, sectionID string) bool {
	re := regexp.MustCompile(`id="` + regexp.QuoteMeta(sectionID) + `"[^>]*class="[^"]*\b(show|hidden)\b[^"]*"`)
	return re.MatchString(htmlContent)
}

// autofixSuggestionsFromHtml extracts the JSON blob the AI-fix panel embeds for the
// client-side JS to consume (see details.html's #suggestionDiv), decoding it into just
// the field this test cares about. This is the same wire content the client receives -
// no internal Go types are involved.
func autofixSuggestionsFromHtml(t *testing.T, htmlContent string) []struct {
	Explanation string `json:"explanation"`
} {
	t.Helper()
	const marker = `id="suggestionDiv" class="hidden">`
	start := strings.Index(htmlContent, marker)
	require.NotEqualf(t, -1, start, "suggestionDiv not found in issue description HTML")
	rest := htmlContent[start+len(marker):]
	end := strings.Index(rest, "</div>")
	require.NotEqualf(t, -1, end, "suggestionDiv not closed in issue description HTML")
	blob := strings.TrimSpace(html.UnescapeString(rest[:end]))

	var suggestions []struct {
		Explanation string `json:"explanation"`
	}
	if blob == "{}" {
		// No suggestions were generated for this issue - a legitimate outcome, distinct
		// from whether the explanation passthrough works.
		return suggestions
	}
	require.NoErrorf(t, json.Unmarshal([]byte(blob), &suggestions), "failed to decode autofix suggestions from issue description HTML")
	return suggestions
}

// fetchIssueDescriptionHtml fetches the rendered issue description HTML via the same
// workspace/executeCommand call the client makes.
func fetchIssueDescriptionHtml(t *testing.T, ctx context.Context, loc server.Local, issueId string) (string, error) {
	t.Helper()
	resp, err := loc.Client.Call(ctx, "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.GenerateIssueDescriptionCommand,
		Arguments: []any{issueId},
	})
	if err != nil {
		return "", err
	}
	var htmlContent string
	if err = resp.UnmarshalResult(&htmlContent); err != nil {
		return "", err
	}
	return htmlContent, nil
}

// pollForAutofixTerminalHtml polls the rendered issue description HTML until the
// success or error section becomes visible, or the timeout elapses.
func pollForAutofixTerminalHtml(t *testing.T, loc server.Local, issueId string) string {
	t.Helper()

	// Using a context timeout instead of assert.Eventually: Eventually spawns a new
	// goroutine per tick without waiting for the previous one to finish, so a slow tick
	// (a real LSP round-trip can outlast the tick interval) can leave a goroutine
	// calling t.Logf/t.Helper() after the test has already finished, which panics.
	// Polling in a single goroutine also means latestHtml/lastErr below need no
	// synchronization.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	var latestHtml string
	var lastErr error
	poll := func() bool {
		pageHtml, err := fetchIssueDescriptionHtml(t, ctx, loc, issueId)
		if err != nil {
			if lastErr == nil || err.Error() != lastErr.Error() {
				t.Logf("checkAutofixExplanation: poll error for issue %s (will keep retrying): %v", issueId, err)
			}
			lastErr = err
			return false
		}
		latestHtml = pageHtml
		return sectionShown(pageHtml, "fixes-section") || sectionShown(pageHtml, "fixes-error-section")
	}

	if poll() {
		return latestHtml
	}
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("autofix for issue %s never reached a terminal state (last poll error: %v)", issueId, lastErr)
		case <-ticker.C:
			if poll() {
				return latestHtml
			}
		}
	}
}

// checkAutofixExplanation asserts the AI explanation reaches the client via the
// rendered issue description HTML, and cross-checks AiFixHandler's internal state for a
// real error message if autofix failed.
func checkAutofixExplanation(t *testing.T, engine workflow.Engine, loc server.Local, issueId string) {
	t.Helper()

	// Setup: fail fast if the template markup this test depends on has changed shape,
	// rather than hitting the misleading 5-minute timeout below. Bounded so a hung
	// call fails fast too, instead of running out the default go test timeout.
	preflightCtx, preflightCancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer preflightCancel()
	preflightHtml, err := fetchIssueDescriptionHtml(t, preflightCtx, loc, issueId)
	require.NoErrorf(t, err, "failed to fetch issue description HTML for issue %s", issueId)
	require.Truef(t, sectionTagPresent(preflightHtml, "fixes-section"), "template markup changed: fixes-section id/class structure not found")
	require.Truef(t, sectionTagPresent(preflightHtml, "fixes-error-section"), "template markup changed: fixes-error-section id/class structure not found")

	// Poll until autofix reaches a terminal state.
	latestHtml := pollForAutofixTerminalHtml(t, loc, issueId)

	// Assert against AiFixHandler's internal state first, since it carries the real
	// error text if autofix failed.
	// Safe to pass nil for featureFlagService: the priming calls in checkAutofixDiffs
	// (via GenerateIssueDescriptionCommand) already construct the singleton with a real
	// service before this is called.
	htmlRenderer, err := code.GetHTMLRenderer(engine, nil)
	require.NoError(t, err)
	aiFixHandler := htmlRenderer.AiFixHandler
	require.NoErrorf(t, aiFixHandler.GetAiFixDiffError(), "autofix failed for issue %s", issueId)

	// Assert the client-visible HTML also shows no failure.
	require.Falsef(t, sectionShown(latestHtml, "fixes-error-section"), "autofix failed for issue %s", issueId)

	internalSuggestions := aiFixHandler.GetAiFixDiffResult()
	if len(internalSuggestions) == 0 {
		// A legitimate outcome (codeFixDiffs.handleResponse treats "no good fix found"
		// as AiFixSuccess with no suggestions) - unrelated to whether the explanation
		// passthrough works, so there's nothing to assert here.
		t.Logf("autofix for issue %s completed successfully but produced no suggestions", issueId)
		return
	}

	htmlSuggestions := autofixSuggestionsFromHtml(t, latestHtml)
	require.NotEmptyf(t, htmlSuggestions, "internal state has %d suggestion(s) but none reached the rendered HTML", len(internalSuggestions))
	assert.NotEmptyf(t, internalSuggestions[0].Explanation, "autofix suggestion %s has no explanation in AiFixHandler's internal state", internalSuggestions[0].FixId)
	assert.NotEmptyf(t, htmlSuggestions[0].Explanation, "autofix suggestion %s has no explanation in the client-visible HTML", internalSuggestions[0].FixId)
}

func isNotStandardRegion(engine workflow.Engine) bool {
	ep := types.GetGlobalString(engine.GetConfiguration(), types.SettingApiEndpoint)
	return ep != "https://api.snyk.io" && ep != ""
}

// enableOnlyProducts sets only the given products active and disables all others.
// Applying this to each smoke test prevents unnecessary scan passes and cuts suite time.
func enableOnlyProducts(t *testing.T, engine workflow.Engine, products ...product.Product) {
	t.Helper()
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykOssEnabled), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykIacEnabled), false)
	conf.Set(configresolver.UserGlobalKey(types.SettingSnykSecretsEnabled), false)
	for _, p := range products {
		switch p {
		case product.ProductCode:
			conf.Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
		case product.ProductOpenSource:
			conf.Set(configresolver.UserGlobalKey(types.SettingSnykOssEnabled), true)
		case product.ProductInfrastructureAsCode:
			conf.Set(configresolver.UserGlobalKey(types.SettingSnykIacEnabled), true)
		case product.ProductSecrets:
			conf.Set(configresolver.UserGlobalKey(types.SettingSnykSecretsEnabled), true)
		case product.ProductUnknown:
			// no corresponding setting
		}
	}
}

func setupRepoAndInitialize(t *testing.T, repo string, commit string, manifestFile string, loc server.Local, engine workflow.Engine, tokenService *config.TokenServiceImpl, extraDeps ...di.Dependencies) types.FilePath {
	t.Helper()
	return setupRepoAndInitializeInDir(t, types.FilePath(testutil.TempDirWithRetry(t)), repo, commit, loc, engine, tokenService, extraDeps...)
}

// setupRepoAndInitializeInDir clones a repo into the given rootDir and initializes the server with it.
// Use this variant when the temp dir must be allocated before setupServer to ensure correct t.Cleanup
// LIFO ordering on Windows (server closes before temp dir removal).
//
// When repo is NodejsGoof and sharedGoofDir is populated by TestMain, this uses copyGoofDir
// (a fast local clone) instead of a network clone.
func setupRepoAndInitializeInDir(t *testing.T, rootDir types.FilePath, repo string, commit string, loc server.Local, engine workflow.Engine, tokenService *config.TokenServiceImpl, extraDeps ...di.Dependencies) types.FilePath {
	t.Helper()

	// Wait for scans to complete before temp dir removal (LIFO order).
	// This prevents Windows file locking issues where HTTP requests are still in flight during cleanup.
	// When extraDeps is omitted the wait is skipped — callers that omit deps must disable all
	// scanning products so no in-flight requests can hold file locks.
	var agg scanstates.Aggregator
	if len(extraDeps) > 0 {
		agg = extraDeps[0].ScanStateAggregator
	}
	t.Cleanup(func() {
		if agg != nil {
			waitForAllScansToComplete(t, agg)
		}
	})

	var cloneTargetDir types.FilePath
	switch repo {
	case testsupport.NodejsGoof:
		if commit != "" && commit != sharedGoofCommit {
			t.Fatalf("setupRepoAndInitializeInDir: shared goof clone is at %s but caller requested %s; update sharedGoofCommit or use a different repo URL", sharedGoofCommit, commit)
		}
		// Copy into rootDir (pre-allocated by caller) so its t.Cleanup registration
		// preserves LIFO ordering: server shuts down before rootDir is removed.
		cloneTargetDir = copyGoofDirInto(t, string(rootDir))
	case snykconGoofURL:
		if commit != "" && commit != sharedSnykconGoofCommit {
			t.Fatalf("setupRepoAndInitializeInDir: shared snykcon-goof clone is at %s but caller requested %s; update sharedSnykconGoofCommit or use a different repo URL", sharedSnykconGoofCommit, commit)
		}
		cloneTargetDir = copySnykconGoofDirInto(t, string(rootDir))
	default:
		var err error
		cloneTargetDir, err = folderconfig.SetupCustomTestRepo(t, rootDir, repo, commit, engine.GetLogger(), false)
		if err != nil {
			t.Fatal(err, "Couldn't setup test repo")
		}
	}

	initParams := prepareInitParams(t, cloneTargetDir, engine)
	ensureInitialized(t, engine, tokenService, loc, initParams, nil)
	return cloneTargetDir
}

// buildSmokeTestSettings creates a complete DidChangeConfigurationParams from config.
// This ensures all critical fields (token, endpoint, etc.) are preserved.
func buildSmokeTestSettings(engine workflow.Engine) types.DidChangeConfigurationParams {
	cfg := engine.GetConfiguration()
	return types.DidChangeConfigurationParams{
		Settings: types.LspConfigurationParam{
			Settings: map[string]*types.ConfigSetting{
				types.SettingApiEndpoint:                  {Value: types.GetGlobalString(cfg, types.SettingApiEndpoint), Changed: true},
				types.SettingToken:                        {Value: config.GetToken(cfg), Changed: true},
				types.SettingOrganization:                 {Value: cfg.GetString(configuration.ORGANIZATION), Changed: true},
				types.SettingTrustEnabled:                 {Value: false, Changed: true},
				types.SettingSeverityFilterCritical:       {Value: true, Changed: true},
				types.SettingSeverityFilterHigh:           {Value: true, Changed: true},
				types.SettingSeverityFilterMedium:         {Value: true, Changed: true},
				types.SettingSeverityFilterLow:            {Value: true, Changed: true},
				types.SettingAuthenticationMethod:         {Value: string(config.GetAuthenticationMethodFromConfig(cfg)), Changed: true},
				types.SettingAutomaticAuthentication:      {Value: false, Changed: true},
				types.SettingScanNetNew:                   {Value: types.GetGlobalBool(cfg, types.SettingScanNetNew), Changed: true},
				types.SettingSnykCodeEnabled:              {Value: types.GetGlobalBool(cfg, types.SettingSnykCodeEnabled), Changed: true},
				types.SettingSnykIacEnabled:               {Value: types.GetGlobalBool(cfg, types.SettingSnykIacEnabled), Changed: true},
				types.SettingSnykOssEnabled:               {Value: types.GetGlobalBool(cfg, types.SettingSnykOssEnabled), Changed: true},
				types.SettingCliPath:                      {Value: types.GetGlobalString(cfg, types.SettingCliPath), Changed: true},
				types.SettingEnableSnykOssQuickFixActions: {Value: true, Changed: true},
				types.SettingEnableSnykLearnCodeActions:   {Value: true, Changed: true},
			},
		},
	}
}

// waitForAllScansToComplete waits for all in-progress scans to finish.
// This is used in cleanup to ensure file handles are released before temp directory removal.
func waitForAllScansToComplete(t *testing.T, agg scanstates.Aggregator) {
	t.Helper()
	// Wait for both working directory and reference scans to complete.
	// Uses maxIntegTestDuration to handle tests with many concurrent folders (e.g. Test_Concurrent_CLI_Runs)
	// where reference scans may still be running after working directory scans finish.
	// Polls every second to reduce lock contention on the ScanStateAggregator mutex during
	// long-running concurrent scan scenarios.
	_ = assert.Eventually(t, func() bool {
		snapshot := agg.StateSnapshot()
		return snapshot.AllScansFinishedWorkingDirectory && snapshot.AllScansFinishedReference
	}, maxIntegTestDuration, time.Second)
}

func prepareInitParams(t *testing.T, cloneTargetDir types.FilePath, engine workflow.Engine) types.InitializeParams {
	t.Helper()

	folder := types.WorkspaceFolder{
		Name: "Test Repo",
		Uri:  uri.PathToUri(cloneTargetDir),
	}

	setUniqueCliPath(t, engine)

	cfg := engine.GetConfiguration()
	clientParams := types.InitializeParams{
		WorkspaceFolders: []types.WorkspaceFolder{folder},
		InitializationOptions: types.InitializationOptions{
			Settings: map[string]*types.ConfigSetting{
				types.SettingApiEndpoint:                  {Value: os.Getenv("SNYK_API"), Changed: true},
				types.SettingToken:                        {Value: config.GetToken(cfg), Changed: true},
				types.SettingOrganization:                 {Value: cfg.GetString(configuration.ORGANIZATION), Changed: true},
				types.SettingTrustEnabled:                 {Value: false, Changed: true},
				types.SettingSeverityFilterCritical:       {Value: true, Changed: true},
				types.SettingSeverityFilterHigh:           {Value: true, Changed: true},
				types.SettingSeverityFilterMedium:         {Value: true, Changed: true},
				types.SettingSeverityFilterLow:            {Value: true, Changed: true},
				types.SettingAuthenticationMethod:         {Value: string(types.TokenAuthentication), Changed: true},
				types.SettingAutomaticAuthentication:      {Value: false, Changed: true},
				types.SettingScanNetNew:                   {Value: types.GetGlobalBool(cfg, types.SettingScanNetNew), Changed: true},
				types.SettingSnykCodeEnabled:              {Value: types.GetGlobalBool(cfg, types.SettingSnykCodeEnabled), Changed: true},
				types.SettingSnykIacEnabled:               {Value: types.GetGlobalBool(cfg, types.SettingSnykIacEnabled), Changed: true},
				types.SettingSnykOssEnabled:               {Value: types.GetGlobalBool(cfg, types.SettingSnykOssEnabled), Changed: true},
				types.SettingCliPath:                      {Value: types.GetGlobalString(cfg, types.SettingCliPath), Changed: true},
				types.SettingEnableSnykOssQuickFixActions: {Value: true, Changed: true},
				types.SettingEnableSnykLearnCodeActions:   {Value: true, Changed: true},
			},
		},
	}
	return clientParams
}

func setUniqueCliPath(t *testing.T, engine workflow.Engine) {
	t.Helper()
	if sharedCLIPath != "" {
		engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliPath), sharedCLIPath)
		return
	}
	// Fallback for single-test runs outside TestMain: set an empty destination so the
	// Initializer will download the CLI on demand.
	discovery := install.Discovery{}
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliPath), filepath.Join(t.TempDir(), discovery.ExecutableName(false)))
}

func checkFeatureFlagStatus(t *testing.T, engine workflow.Engine, loc *server.Local) {
	t.Helper()
	// only check on mt-us
	if isNotStandardRegion(engine) {
		return
	}
	waitForNetwork(engine)
	call, err := loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.GetFeatureFlagStatus,
		Arguments: []any{"bitbucketConnectApp"},
	})

	assert.NoError(t, err)

	if err := call.Error(); err != nil {
		engine.GetLogger().Error().Err(err).Msg("FeatureFlagStatus Command failed")
	}

	engine.GetLogger().Debug().Str("FeatureFlagStatus", call.ResultString()).Msg("Command result")

	var result map[string]any
	if err := json.Unmarshal([]byte(call.ResultString()), &result); err != nil {
		t.Fatal("Failed to parse the command result", err)
	}

	ok, _ := result["ok"].(bool)
	assert.Truef(t, ok, "expected feature flag bitbucketConnectApp to be enabled")
}

func Test_SmokeSnykCodeFileScan(t *testing.T) {
	t.Parallel()
	acquireCodeAPISlot(t)
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	repoTempDir := types.FilePath(testutil.TempDirWithRetry(t))
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductCode)

	cloneTargetDir := setupRepoAndInitializeInDir(t, repoTempDir, testsupport.NodejsGoof, "0336589", loc, engine, tokenService, deps)
	cloneTargetDirString := string(cloneTargetDir)

	testPath := types.FilePath(filepath.Join(cloneTargetDirString, "app.js"))

	_ = textDocumentDidSave(t, &loc, testPath)

	assert.Eventually(t, checkForPublishedDiagnostics(t, engine, testPath, -1, jsonRPCRecorder), 5*time.Minute, time.Millisecond)
	waitForDeltaScan(t, deps.ScanStateAggregator)
}

func Test_SmokeUncFilePath(t *testing.T) {
	t.Parallel()
	acquireCodeAPISlot(t)
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	testsupport.OnlyOnWindows(t, "testing windows UNC file paths")
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductCode)
	testutil.EnableSastAndAutoFix(engine)
	// This test verifies UNC path handling end-to-end including a real Snyk Code scan.
	// It keeps the full goof clone (not a minimal fixture) so Code detection is reliable on Windows.
	cloneTargetDir, err := folderconfig.SetupCustomTestRepo(t, types.FilePath(t.TempDir()), testsupport.NodejsGoof, "0336589", engine.GetLogger(), false)
	if err != nil {
		t.Fatal(err, "Couldn't setup test repo")
	}

	uncPath := "\\\\localhost\\" + strings.Replace(string(cloneTargetDir), ":", "$", 1)
	_, err = os.Stat(uncPath)
	assert.NoError(t, err)

	initializeParams := prepareInitParams(t, types.FilePath(uncPath), engine)
	ensureInitialized(t, engine, tokenService, loc, initializeParams, nil)
	waitForScan(t, uncPath, engine)
	testPath := types.FilePath(filepath.Join(uncPath, "app.js"))

	assert.Eventually(t, checkForPublishedDiagnostics(t, engine, testPath, -1, jsonRPCRecorder), maxIntegTestDuration, time.Millisecond)
	waitForDeltaScan(t, deps.ScanStateAggregator)
}

func Test_SmokeSnykCodeDelta_NewVulns(t *testing.T) {
	t.Parallel()
	acquireCodeAPISlot(t)
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductCode)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)
	testutil.EnableSastAndAutoFix(engine)
	scanAggregator := deps.ScanStateAggregator
	fileWithNewVulns := "vulns.js"
	cloneTargetDir := copyGoofDir(t)
	cloneTargetDirString := string(cloneTargetDir)

	sourceContent, err := os.ReadFile(filepath.Join(cloneTargetDirString, "app.js"))
	require.NoError(t, err)

	newFileInCurrentDir(t, cloneTargetDirString, fileWithNewVulns, string(sourceContent))

	initParams := prepareInitParams(t, cloneTargetDir, engine)

	ensureInitialized(t, engine, tokenService, loc, initParams, nil)

	waitForScan(t, cloneTargetDirString, engine)

	waitForDeltaScan(t, scanAggregator)
	checkForDeltaScanParams(t, jsonRPCRecorder, cloneTargetDirString, product.ProductCode)
	newVulnFilePath := filepath.Clean(filepath.Join(cloneTargetDirString, fileWithNewVulns))
	assertDeltaNewIssuesInFile(t, jsonRPCRecorder, cloneTargetDir, newVulnFilePath)
}

func Test_SmokeSnykCodeDelta_NoNewIssuesFound(t *testing.T) {
	t.Parallel()
	acquireCodeAPISlot(t)
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductCode)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)
	scanAggregator := deps.ScanStateAggregator

	fileWithNewVulns := "vulns.js"
	cloneTargetDir := copyGoofDir(t)
	cloneTargetDirString := string(cloneTargetDir)

	newFileInCurrentDir(t, cloneTargetDirString, fileWithNewVulns, "// no problems")

	initParams := prepareInitParams(t, cloneTargetDir, engine)

	ensureInitialized(t, engine, tokenService, loc, initParams, nil)

	waitForScan(t, cloneTargetDirString, engine)

	waitForDeltaScan(t, scanAggregator)
	checkForDeltaScanParams(t, jsonRPCRecorder, cloneTargetDirString, product.ProductCode)
	assertDeltaNoNewIssues(t, jsonRPCRecorder, cloneTargetDir)
}

func Test_SmokeSnykCodeDelta_NoNewIssuesFound_JavaGoof(t *testing.T) {
	// Note: t.Parallel() omitted — concurrent non-Code SHARD_3 tests interfere
	// with Code scan context initialization under high parallel load.
	acquireCodeAPISlot(t)
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_3")
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductCode)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)
	scanAggregator := deps.ScanStateAggregator

	cloneTargetDir := initLocalFixtureRepoFromTestdata(t, []string{
		"smokefix/java/VulnApp.java",
		"smokefix/java/pom.xml",
	})

	cloneTargetDirString := string(cloneTargetDir)

	initParams := prepareInitParams(t, cloneTargetDir, engine)

	ensureInitialized(t, engine, tokenService, loc, initParams, nil)

	waitForScan(t, cloneTargetDirString, engine)

	waitForDeltaScan(t, scanAggregator)
	checkForDeltaScanParams(t, jsonRPCRecorder, cloneTargetDirString, product.ProductCode)
	assertDeltaNoNewIssues(t, jsonRPCRecorder, cloneTargetDir)
}

// Test_SmokeSnykCodeDelta_SubfolderWorkspace verifies that delta findings work correctly
// when the workspace folder is a subfolder of the git repository root.
// This reproduces the bug where git.PlainOpen fails for subfolders because it doesn't
// walk up parent directories to find .git. The fix uses PlainOpenWithOptions with DetectDotGit.
func Test_SmokeSnykCodeDelta_SubfolderWorkspace(t *testing.T) {
	t.Parallel()
	acquireCodeAPISlot(t)
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	testutil.OnlyEnableCode(t, engine)
	testutil.EnableSastAndAutoFix(engine)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)
	scanAggregator := deps.ScanStateAggregator

	// Use a local copy of the shared goof clone as the git root (fast local clone, no network).
	gitRoot := copyGoofDir(t)
	gitRootString := string(gitRoot)

	// Create a subfolder inside the git repo — this will be our workspace folder,
	// simulating how IntelliJ sends a content root that is a subdirectory of the git repo
	subfolder := filepath.Join(gitRootString, "subproject")
	require.NoError(t, os.MkdirAll(subfolder, 0o755))

	// Create a file with unique vulnerable content to ensure delta identifies it as new.
	// Using unique content avoids false negatives from fingerprint matching with baseline files.
	newFileInCurrentDir(t, subfolder, "vulns.js", `
var express = require('express');
var app = express();
app.get('/unique_subfolder_test', function(req, res) {
   var input = req.query.userInput;
   res.send(input);
});
`)

	// Use the SUBFOLDER as the workspace folder (not the git root)
	subfolderPath := types.FilePath(subfolder)
	initParams := prepareInitParams(t, subfolderPath, engine)

	ensureInitialized(t, engine, tokenService, loc, initParams, nil)

	waitForScan(t, subfolder, engine)
	waitForDeltaScan(t, scanAggregator)

	// Verify scan completed successfully — before the fix, this would fail with
	// "repository not found" or a missing delta reference
	checkForDeltaScanParams(t, jsonRPCRecorder, subfolder, product.ProductCode)

	newVulnFilePath := filepath.Clean(filepath.Join(subfolder, "vulns.js"))
	assertDeltaNewIssuesInFile(t, jsonRPCRecorder, subfolderPath, newVulnFilePath)
}

// Note: t.Parallel() omitted — the unmanaged CLI scan (--unmanaged for C/C++ repos)
// is CPU/IO-intensive and consistently times out at maxIntegTestDuration when competing
// with parallel shard-1 tests for CLI resources and API bandwidth.
func Test_SmokeScanUnmanaged(t *testing.T) {
	testsupport.NotOnWindows(t, "git clone does not work here. dunno why. ") // FIXME
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_4")
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	// OSS-only: unmanaged scan is an OSS-specific path (--unmanaged for C/C++ repos).
	enableOnlyProducts(t, engine, product.ProductOpenSource)
	// When scan net-new is on, FilterAndPublishDiagnostics keeps only IsNew issues; enrichment/baseline
	// timing on CI (especially Linux /tmp layouts) can leave every OSS issue filtered out while the CLI
	// scan still succeeds. This test asserts unmanaged finding volume, not net-new only.
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanNetNew), false)

	cloneTargetDir, err := folderconfig.SetupCustomTestRepo(t, types.FilePath(t.TempDir()), testsupport.CppGoof, "259ea516a4ec", engine.GetLogger(), false)
	if err != nil {
		t.Fatal(err, "Couldn't setup test repo")
	}
	if resolved, evalErr := filepath.EvalSymlinks(string(cloneTargetDir)); evalErr == nil {
		cloneTargetDir = types.FilePath(resolved)
	}
	cloneTargetDirString := string(cloneTargetDir)

	initParams := prepareInitParams(t, cloneTargetDir, engine)

	// AdditionalParameters is internal-only (not transmitted via LSP), so we must persist it
	// directly to storage before initialization triggers the scan.
	engineConfig := engine.GetConfiguration()
	fp := string(types.PathKey(cloneTargetDir))
	engineConfig.Set(configresolver.UserFolderKey(fp, types.SettingAdditionalParameters), &configresolver.LocalConfigField{Value: []string{"--unmanaged"}, Changed: true})

	ensureInitialized(t, engine, tokenService, loc, initParams, nil)

	waitForScan(t, cloneTargetDirString, engine)
	checkForScanParams(t, jsonRPCRecorder, cloneTargetDirString, product.ProductOpenSource)
	waitForDeltaScan(t, deps.ScanStateAggregator)

	// Diagnostics can arrive after $/snyk.scan reports Success (same pattern as checkOnlyOneQuickFixCodeAction).
	var issueList []types.ScanIssue
	require.Eventually(t, func() bool {
		issueList = getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductOpenSource, cloneTargetDir)
		return len(issueList) > 10
	}, maxIntegTestDuration, time.Millisecond,
		"publishDiagnostics did not report more than 10 unmanaged OSS issues for folder %s", cloneTargetDir)
}

type lspFolderConfigNotifOpts struct {
	clearNotifications               bool
	waitForNonEmptyAutoDeterminedOrg bool
	requireAdditionalParameters      string
	requireSetting                   *requiredSetting
}

type requiredSetting struct {
	name string
	want any
}

type lspFolderConfigNotifOption func(*lspFolderConfigNotifOpts)

func lspFolderConfigClearAfter(clearNotifications bool) lspFolderConfigNotifOption {
	return func(o *lspFolderConfigNotifOpts) { o.clearNotifications = clearNotifications }
}

// lspFolderConfigWaitForAutoDeterminedOrg makes requireLspFolderConfigNotification wait until the
// newest $/snyk.configuration notification has non-empty SettingAutoDeterminedOrg for every path in
// validators (LDX-Sync can populate folder configs before autoDeterminedOrg is ready).
func lspFolderConfigWaitForAutoDeterminedOrg() lspFolderConfigNotifOption {
	return func(o *lspFolderConfigNotifOpts) { o.waitForNonEmptyAutoDeterminedOrg = true }
}

func lspFolderConfigRequireAdditionalParameters(want string) lspFolderConfigNotifOption {
	return func(o *lspFolderConfigNotifOpts) { o.requireAdditionalParameters = want }
}

// lspFolderConfigRequireSettingValue gates the wait on a notification that already reflects
// the change the caller just made, so a notification emitted before it is skipped.
func lspFolderConfigRequireSettingValue(name string, want any) lspFolderConfigNotifOption {
	return func(o *lspFolderConfigNotifOpts) { o.requireSetting = &requiredSetting{name: name, want: want} }
}

func parseLspFolderConfigNotifOpts(opts ...lspFolderConfigNotifOption) lspFolderConfigNotifOpts {
	o := lspFolderConfigNotifOpts{clearNotifications: true}
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

func folderConfigPathsMatch(a, b types.FilePath) bool {
	ka, kb := types.PathKey(a), types.PathKey(b)
	if ka == kb {
		return true
	}
	ra, err1 := filepath.EvalSymlinks(string(ka))
	rb, err2 := filepath.EvalSymlinks(string(kb))
	if err1 != nil || err2 != nil {
		return false
	}
	return types.PathKey(types.FilePath(ra)) == types.PathKey(types.FilePath(rb))
}

func configSettingHasNonEmptyStringValue(s *types.ConfigSetting) bool {
	if s == nil || s.Value == nil {
		return false
	}
	switch v := s.Value.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	default:
		return strings.TrimSpace(fmt.Sprint(v)) != ""
	}
}

func folderConfigsHaveNonEmptyAutoDeterminedOrgForValidators(
	param types.LspConfigurationParam,
	validators map[types.FilePath]func(types.LspFolderConfig),
) bool {
	if len(validators) == 1 && len(param.FolderConfigs) == 1 {
		var want types.FilePath
		for w := range validators {
			want = w
			break
		}
		fc := param.FolderConfigs[0]
		if !folderConfigPathsMatch(fc.FolderPath, want) {
			return false
		}
		return configSettingHasNonEmptyStringValue(fc.Settings[types.SettingAutoDeterminedOrg])
	}
	for wantPath := range validators {
		var match *types.LspFolderConfig
		for i := range param.FolderConfigs {
			if folderConfigPathsMatch(param.FolderConfigs[i].FolderPath, wantPath) {
				match = &param.FolderConfigs[i]
				break
			}
		}
		if match == nil {
			return false
		}
		if !configSettingHasNonEmptyStringValue(match.Settings[types.SettingAutoDeterminedOrg]) {
			return false
		}
	}
	return true
}

// folderConfigNotificationMatchesValidators reports whether param contains exactly one
// folder config per validator path (no extras). Stale notifications from prior workspace
// changes often include removed folders; skipping those avoids flaky assertions.
func folderConfigNotificationMatchesValidators(
	param types.LspConfigurationParam,
	validators map[types.FilePath]func(types.LspFolderConfig),
) bool {
	if len(param.FolderConfigs) != len(validators) {
		return false
	}
	for wantPath := range validators {
		found := false
		for _, fc := range param.FolderConfigs {
			if folderConfigPathsMatch(fc.FolderPath, wantPath) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// folderConfigsCarryAdditionalParameters gates a notification on the additional_parameters
// value the caller's own trigger just sent, so a notification emitted before that trigger
// is skipped rather than mistaken for the response to it.
func folderConfigsCarryAdditionalParameters(
	param types.LspConfigurationParam,
	validators map[types.FilePath]func(types.LspFolderConfig),
	want string,
) bool {
	if want == "" {
		return true
	}
	for wantPath := range validators {
		matched := false
		for _, fc := range param.FolderConfigs {
			if !folderConfigPathsMatch(fc.FolderPath, wantPath) {
				continue
			}
			setting := fc.Settings[types.SettingAdditionalParameters]
			if setting == nil {
				continue
			}
			values, ok := setting.Value.([]any)
			if !ok || len(values) != 1 || values[0] != want {
				continue
			}
			matched = true
			break
		}
		if !matched {
			return false
		}
	}
	return true
}

func folderConfigsCarrySetting(
	param types.LspConfigurationParam,
	validators map[types.FilePath]func(types.LspFolderConfig),
	want *requiredSetting,
) bool {
	if want == nil {
		return true
	}
	for wantPath := range validators {
		matched := false
		for _, fc := range param.FolderConfigs {
			if !folderConfigPathsMatch(fc.FolderPath, wantPath) {
				continue
			}
			if setting := fc.Settings[want.name]; setting != nil && reflect.DeepEqual(setting.Value, want.want) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// tryParseLatestMatchingFolderConfig walks notifications newest-first and returns the first
// $/snyk.configuration payload that satisfies cfg (including optional autoDeterminedOrg wait).
func tryParseLatestMatchingFolderConfig(
	notifications []jrpc2.Request,
	cfg lspFolderConfigNotifOpts,
	validators map[types.FilePath]func(types.LspFolderConfig),
) (types.LspConfigurationParam, bool) {
	for i := len(notifications) - 1; i >= 0; i-- {
		var param types.LspConfigurationParam
		if err := notifications[i].UnmarshalParams(&param); err != nil || len(param.FolderConfigs) == 0 {
			continue
		}
		if !folderConfigNotificationMatchesValidators(param, validators) {
			continue
		}
		if cfg.waitForNonEmptyAutoDeterminedOrg {
			if !folderConfigsHaveNonEmptyAutoDeterminedOrgForValidators(param, validators) {
				continue
			}
		}
		if !folderConfigsCarryAdditionalParameters(param, validators, cfg.requireAdditionalParameters) {
			continue
		}
		if !folderConfigsCarrySetting(param, validators, cfg.requireSetting) {
			continue
		}
		return param, true
	}
	return types.LspConfigurationParam{}, false
}

func countValidatedFolderConfigs(
	lastConfigParam types.LspConfigurationParam,
	validators map[types.FilePath]func(types.LspFolderConfig),
) int {
	validationsCount := 0
	// Fast path when callers pass exactly one folder config and one validator; not required for correctness.
	if len(lastConfigParam.FolderConfigs) == 1 && len(validators) == 1 {
		fc := lastConfigParam.FolderConfigs[0]
		for wantPath, onlyValidator := range validators {
			if folderConfigPathsMatch(fc.FolderPath, wantPath) {
				validationsCount++
				onlyValidator(fc)
			}
			return validationsCount
		}
	}
	for _, folderConfig := range lastConfigParam.FolderConfigs {
		var validator func(types.LspFolderConfig)
		for wantPath, v := range validators {
			if folderConfigPathsMatch(folderConfig.FolderPath, wantPath) {
				validator = v
				break
			}
		}
		if validator != nil {
			validationsCount++
			validator(folderConfig)
		}
	}
	return validationsCount
}

// requireLspFolderConfigNotification checks that a $/snyk.configuration notification
// contains the expected folder configs. validators is a map of folder path to validation function.
// By default, notifications are cleared after validation; pass lspFolderConfigClearAfter(false) to keep them.
func requireLspFolderConfigNotification(t *testing.T, jsonRpcRecorder *testsupport.JsonRPCRecorder, validators map[types.FilePath]func(types.LspFolderConfig), opts ...lspFolderConfigNotifOption) {
	t.Helper()

	cfg := parseLspFolderConfigNotifOpts(opts...)
	deadline := 10 * time.Second
	if cfg.waitForNonEmptyAutoDeterminedOrg {
		deadline = 30 * time.Second
	}

	var lastConfigParam types.LspConfigurationParam
	require.Eventuallyf(t, func() bool {
		notifications := jsonRpcRecorder.FindNotificationsByMethod("$/snyk.configuration")
		param, ok := tryParseLatestMatchingFolderConfig(notifications, cfg, validators)
		if !ok {
			return false
		}
		lastConfigParam = param
		return true
	}, deadline, time.Millisecond, "No $/snyk.configuration notification with folder configs")

	validationsCount := countValidatedFolderConfigs(lastConfigParam, validators)
	require.Equal(t, len(lastConfigParam.FolderConfigs), validationsCount, "Not all folder configs were validated")

	if cfg.clearNotifications {
		jsonRpcRecorder.ClearNotifications()
	}
}

func Test_SmokeOrgSelection(t *testing.T) {
	t.Parallel()
	setupOrgSelectionTest := func(t *testing.T) (workflow.Engine, *config.TokenServiceImpl, server.Local, *testsupport.JsonRPCRecorder, types.FilePath, types.InitializeParams) {
		t.Helper()
		engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_3")
		loc, jsonRpcRecorder, _ := setupServer(t, engine, tokenService, WithRealDI())
		enableOnlyProducts(t, engine, product.ProductOpenSource)

		repo, err := folderconfig.SetupCustomTestRepo(t, types.FilePath(t.TempDir()), testsupport.PythonGoof, "", engine.GetLogger(), false)
		require.NoError(t, err)
		require.NotEmpty(t, repo)
		require.NoError(t, err)

		initParams := prepareInitParams(t, repo, engine)
		if initParams.InitializationOptions.Settings == nil {
			initParams.InitializationOptions.Settings = make(map[string]*types.ConfigSetting)
		}
		initParams.InitializationOptions.Settings[types.SettingAutomaticDownload] = &types.ConfigSetting{Value: false, Changed: true}
		initParams.InitializationOptions.Settings[types.SettingCliPath] = &types.ConfigSetting{Value: "/some/invalid/path/that/does/not/matter/but/cannot/be/blank", Changed: true}
		initParams.InitializationOptions.Settings[types.SettingAuthenticationMethod] = &types.ConfigSetting{Value: string(types.TokenAuthentication), Changed: true}
		initParams.InitializationOptions.Settings[types.SettingAutomaticAuthentication] = &types.ConfigSetting{Value: false, Changed: true}
		initParams.InitializationOptions.Settings[types.SettingScanAutomatic] = &types.ConfigSetting{Value: "manual", Changed: true}
		return engine, tokenService, loc, jsonRpcRecorder, repo, initParams
	}

	t.Run("authenticated - takes given non-default org, sends folder config after init", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)
		preferredOrg := "non-default"

		// Use LspFolderConfig to transmit folder configuration via LSP
		initParams.InitializationOptions.FolderConfigs = []types.LspFolderConfig{
			{
				FolderPath: repo,
				Settings: map[string]*types.ConfigSetting{
					types.SettingPreferredOrg: {Value: preferredOrg, Changed: true},
				},
			},
		}

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingPreferredOrg])
				require.Equal(t, preferredOrg, fc.Settings[types.SettingPreferredOrg].Value)
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.True(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
			},
		})
	})

	t.Run("authenticated - determines org when nothing is given", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)

		// No folder config needed - LS will auto-determine org
		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
				// LDX-Sync auto-determines the default org from the API, so preferredOrg may be set
				if fc.Settings[types.SettingPreferredOrg] != nil {
					require.NotEmpty(t, fc.Settings[types.SettingPreferredOrg].Value)
				}
			},
		})
	})

	t.Run("authenticated - global default org results in auto mode", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)

		initParams.InitializationOptions.FolderConfigs = []types.LspFolderConfig{
			{FolderPath: repo, Settings: map[string]*types.ConfigSetting{}},
		}

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool), "Default org should result in auto mode")
				// In auto mode, PreferredOrg may be inherited from the global org
				if fc.Settings[types.SettingPreferredOrg] != nil {
					require.NotEmpty(t, fc.Settings[types.SettingPreferredOrg].Value)
				}
			},
		})
	})

	t.Run("authenticated - global non-default org is preserved", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)

		expectedOrg := "00000000-0000-0000-0000-000000000001"

		setupFunc := func(eng workflow.Engine) {
			config.SetOrganization(eng.GetConfiguration(), expectedOrg)
			types.SetPreferredOrgAndOrgSetByUser(eng.GetConfiguration(), repo, expectedOrg, true)
		}

		ensureInitialized(t, engine, tokenService, loc, initParams, setupFunc)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.True(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool), "OrgSetByUser should be true for non-default org")
				require.NotNil(t, fc.Settings[types.SettingPreferredOrg])
				require.Equal(t, expectedOrg, fc.Settings[types.SettingPreferredOrg].Value)
			},
		})
	})

	t.Run("authenticated - adding folder with existing folderConfig. Making sure PreferredOrg is preserved", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)
		repoValidator := func(fc types.LspFolderConfig) {
			require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
			require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
			// PreferredOrg may be inherited from global org in auto mode
		}

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: repoValidator,
		})

		// add folder (LS has not seen before)
		fakeDirFolder, fakeDirFolderPath := addFakeDirAsWorkspaceFolder(t, loc)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: repoValidator,
			fakeDirFolderPath: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool), "OrgSetByUser should be false for new folder in auto mode")
				// PreferredOrg may be inherited from global org in auto mode
			},
		})

		// remove folder
		removeWorkSpaceFolder(t, loc, fakeDirFolder)
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: repoValidator,
		})

		engineConfig := engine.GetConfiguration()
		types.SetPreferredOrgAndOrgSetByUser(engineConfig, fakeDirFolderPath, "any", false)
		types.SetAutoDeterminedOrg(engineConfig, fakeDirFolderPath, "any")

		// re-add folder
		addWorkSpaceFolder(t, loc, fakeDirFolder)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: repoValidator,
			fakeDirFolderPath: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool), "OrgSetByUser must be preserved")
				require.NotNil(t, fc.Settings[types.SettingPreferredOrg], "PreferredOrg must be preserved")
				require.Equal(t, "any", fc.Settings[types.SettingPreferredOrg].Value, "PreferredOrg must be preserved")
			},
		})
	})

	t.Run("authenticated - user blanks folder-level org, so LS uses global org", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)
		t.Cleanup(func() {
			s, _ := folderconfig.ConfigFileFromConfig(engine.GetConfiguration())
			_ = os.Remove(s)
		})

		initialOrg := "00000000-0000-0000-0000-000000000003" // Must be UUID to prevent resolution
		globalOrg := "00000000-0000-0000-0000-000000000002"  // Must be UUID to prevent resolution

		// Use LspFolderConfig to transmit folder configuration via LSP
		if initParams.InitializationOptions.Settings == nil {
			initParams.InitializationOptions.Settings = make(map[string]*types.ConfigSetting)
		}
		initParams.InitializationOptions.Settings[types.SettingOrganization] = &types.ConfigSetting{Value: globalOrg, Changed: true}
		initParams.InitializationOptions.FolderConfigs = []types.LspFolderConfig{
			{
				FolderPath: repo,
				Settings: map[string]*types.ConfigSetting{
					types.SettingPreferredOrg: {Value: initialOrg, Changed: true},
				},
			},
		}

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		// Verify initial state
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.True(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
				require.NotNil(t, fc.Settings[types.SettingPreferredOrg])
				require.Equal(t, initialOrg, fc.Settings[types.SettingPreferredOrg].Value)
			},
		})

		// Verify that the global org is still what we set it to
		require.Equal(t, globalOrg, engine.GetConfiguration().GetString(configuration.ORGANIZATION), "Global org should remain unchanged")

		// Verify that the folder's effective organization equals the preferred org
		require.Equal(t, initialOrg, config.FolderOrganization(engine.GetConfiguration(), repo, engine.GetLogger()), "Folder should use PreferredOrg when not blank and OrgSetByUser is true")

		// User blanks the folder-level org via configuration change
		sendModifiedFolderConfiguration(t, engine, loc, func(eng workflow.Engine, folderConfigs map[types.FilePath]*types.FolderConfig) {
			types.SetPreferredOrgAndOrgSetByUser(eng.GetConfiguration(), repo, "", true)
		})

		// Verify PreferredOrg is now empty and OrgSetByUser is true
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.True(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool), "OrgSetByUser should remain true after user blanks org")
				require.Nil(t, fc.Settings[types.SettingPreferredOrg], "PreferredOrg should be nil after user blanks it")
			},
		})

		// Verify that the global org is still what we set it to
		assert.Equal(t, globalOrg, engine.GetConfiguration().GetString(configuration.ORGANIZATION), "Global org should remain unchanged")

		// Verify that the folder's effective organization equals the global org
		assert.Equal(t, globalOrg, config.FolderOrganization(engine.GetConfiguration(), repo, engine.GetLogger()), "Folder should use global org when PreferredOrg is blank and OrgSetByUser is true")
	})

	t.Run("unauthenticated - re-adding folder with changing the config through workspace/didChangeConfiguration", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)
		t.Cleanup(func() {
			s, _ := folderconfig.ConfigFileFromConfig(engine.GetConfiguration())
			_ = os.Remove(s)
		})
		// Blank the token on this test's own engine config rather than in the
		// process environment: the parallel SHARD_3 siblings read SNYK_TOKEN
		// lazily at test-body time, so os.Setenv("SNYK_TOKEN", "") here races
		// them into an unauthenticated state.
		tokenService.SetToken(engine.GetConfiguration(), "")

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		repoValidator := func(fc types.LspFolderConfig) {
			require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
			require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
			// PreferredOrg may be inherited from global org; AutoDeterminedOrg may be set from LDX-Sync
		}
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: repoValidator,
		})

		// add folder
		fakeDirFolder, fakeDirFolderPath := addFakeDirAsWorkspaceFolder(t, loc)
		fakeDirFolderInitialValidator := func(fc types.LspFolderConfig) {
			require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
			require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
			// PreferredOrg may be inherited from global org
		}

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo:              repoValidator,
			fakeDirFolderPath: fakeDirFolderInitialValidator,
		})

		// remove folder
		removeWorkSpaceFolder(t, loc, fakeDirFolder)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: repoValidator,
		})

		// re-add folder
		addWorkSpaceFolder(t, loc, fakeDirFolder)

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo:              repoValidator,
			fakeDirFolderPath: fakeDirFolderInitialValidator,
		})

		// simulate settings change from the IDE
		sendModifiedFolderConfiguration(t, engine, loc, func(eng workflow.Engine, folderConfigs map[types.FilePath]*types.FolderConfig) {
			types.SetPreferredOrgAndOrgSetByUser(eng.GetConfiguration(), fakeDirFolderPath, "any", true)
		})

		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: repoValidator,
			fakeDirFolderPath: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.True(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
				require.NotNil(t, fc.Settings[types.SettingPreferredOrg])
				require.Equal(t, "any", fc.Settings[types.SettingPreferredOrg].Value)
				require.Nil(t, fc.Settings[types.SettingAutoDeterminedOrg])
			},
		})
	})

	t.Run("authenticated - user opts in to automatic org selection", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)
		t.Cleanup(func() {
			s, _ := folderconfig.ConfigFileFromConfig(engine.GetConfiguration())
			_ = os.Remove(s)
		})

		initialOrg := "00000000-0000-0000-0000-000000000004" // Must be UUID to prevent resolution
		globalOrg := "00000000-0000-0000-0000-000000000002"  // Must be UUID to prevent resolution

		// Use LspFolderConfig to transmit folder configuration via LSP
		if initParams.InitializationOptions.Settings == nil {
			initParams.InitializationOptions.Settings = make(map[string]*types.ConfigSetting)
		}
		initParams.InitializationOptions.Settings[types.SettingOrganization] = &types.ConfigSetting{Value: globalOrg, Changed: true}
		initParams.InitializationOptions.FolderConfigs = []types.LspFolderConfig{
			{
				FolderPath: repo,
				Settings: map[string]*types.ConfigSetting{
					types.SettingPreferredOrg: {Value: initialOrg, Changed: true},
				},
			},
		}

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		// Verify initial state - when OrgSetByUser=true, PreferredOrg is used
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.True(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
				require.NotNil(t, fc.Settings[types.SettingPreferredOrg])
				require.Equal(t, initialOrg, fc.Settings[types.SettingPreferredOrg].Value)
			},
		})
		require.Equal(t, initialOrg, config.FolderOrganization(engine.GetConfiguration(), repo, engine.GetLogger()), "Folder should use PreferredOrg when not blank and OrgSetByUser is true")

		// User opts-in to automatic org selection for the folder
		sendModifiedFolderConfiguration(t, engine, loc, func(eng workflow.Engine, folderConfigs map[types.FilePath]*types.FolderConfig) {
			types.SetPreferredOrgAndOrgSetByUser(eng.GetConfiguration(), repo, "", false)
		})

		// Verify that OrgSetByUser is false
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool), "OrgSetByUser should be false after user opts-in to auto org selection")
				// PreferredOrg may be inherited from global org in auto mode
			},
		}, lspFolderConfigRequireSettingValue(types.SettingOrgSetByUser, false))
		// When OrgSetByUser is false, effective org is AutoDeterminedOrg (if LDX-Sync succeeded) or global org (fallback)
		// Either way, it should NOT be the user's initialOrg anymore
		effectiveOrg := config.FolderOrganization(engine.GetConfiguration(), repo, engine.GetLogger())
		assert.NotEqual(t, initialOrg, effectiveOrg, "Folder should no longer use user's preferred org after opting in to auto selection")
		assert.NotEmpty(t, effectiveOrg, "Folder should have an effective org (either auto-determined or global fallback)")
	})

	t.Run("authenticated - user opts out of automatic org selection", func(t *testing.T) {
		t.Parallel()
		engine, tokenService, loc, jsonRpcRecorder, repo, initParams := setupOrgSelectionTest(t)
		t.Cleanup(func() {
			s, _ := folderconfig.ConfigFileFromConfig(engine.GetConfiguration())
			_ = os.Remove(s)
		})

		globalOrg := "00000000-0000-0000-0000-000000000002" // Must be UUID to prevent resolution

		// Start with auto-selection enabled (no PreferredOrg set)
		if initParams.InitializationOptions.Settings == nil {
			initParams.InitializationOptions.Settings = make(map[string]*types.ConfigSetting)
		}
		initParams.InitializationOptions.Settings[types.SettingOrganization] = &types.ConfigSetting{Value: globalOrg, Changed: true}

		ensureInitialized(t, engine, tokenService, loc, initParams, nil)

		// Verify initial state - when OrgSetByUser=false, effective org is AutoDeterminedOrg or global fallback
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.False(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool))
				// PreferredOrg may be inherited from global org in auto mode
			},
		})
		// Effective org should be non-empty (either AutoDeterminedOrg or global fallback)
		require.NotEmpty(t, config.FolderOrganization(engine.GetConfiguration(), repo, engine.GetLogger()), "Folder should have an effective org when OrgSetByUser is false")

		// User opts-out of automatic org selection for the folder
		sendModifiedFolderConfiguration(t, engine, loc, func(eng workflow.Engine, folderConfigs map[types.FilePath]*types.FolderConfig) {
			types.SetPreferredOrgAndOrgSetByUser(eng.GetConfiguration(), repo, "", true)
		})

		// Verify that OrgSetByUser is true, and the folder's effective org is the global one
		requireLspFolderConfigNotification(t, jsonRpcRecorder, map[types.FilePath]func(fc types.LspFolderConfig){
			repo: func(fc types.LspFolderConfig) {
				require.NotNil(t, fc.Settings[types.SettingOrgSetByUser])
				require.True(t, fc.Settings[types.SettingOrgSetByUser].Value.(bool), "OrgSetByUser should be true after user opts-out of auto org selection")
				require.Nil(t, fc.Settings[types.SettingPreferredOrg], "PreferredOrg should be nil")
			},
		})
		// When OrgSetByUser=true and PreferredOrg is empty, effective org is global org
		assert.Equal(t, globalOrg, config.FolderOrganization(engine.GetConfiguration(), repo, engine.GetLogger()), "Folder should use global org when OrgSetByUser is true and PreferredOrg is empty")
	})
}

func ensureInitialized(t *testing.T, engine workflow.Engine, tokenService *config.TokenServiceImpl, loc server.Local, initParams types.InitializeParams, preInitSetupFunc func(workflow.Engine)) {
	t.Helper()
	if os.Getenv("SNYK_LOG_LEVEL") == "" {
		// Set the in-process log level to "info" when no env-level override is
		// active. config.SetLogLevel writes the zerolog global atomically; there
		// is no need to propagate this through os.Setenv because SetupLogging
		// (called immediately below) reads GetLogLevel() for the in-process level.
		config.SetLogLevel(zerolog.LevelInfoValue)
	}
	config.SetupLogging(engine, tokenService, nil) // we don't need to send logs to the client
	engineConfig := engine.GetConfiguration()
	engineConfig.Set(configuration.DEBUG, engine.GetLogger().GetLevel() == zerolog.DebugLevel)

	documentURI := initParams.WorkspaceFolders[0].Uri
	commitHash := getCurrentCommitHash(t, uri.PathFromUri(documentURI))

	// Sanitize test name to make it safe for file system paths
	sanitizedTestName := testsupport.PathSafeTestName(t)

	if initParams.ClientInfo.Name == "" {
		initParams.ClientInfo.Name = "snyk-ls_(" + sanitizedTestName + ")"
		initParams.ClientInfo.Version = commitHash
	}

	if initParams.InitializationOptions.IntegrationName == "" {
		initParams.InitializationOptions.IntegrationName = "ls-smoke-tests(" + sanitizedTestName + ")"
		initParams.InitializationOptions.IntegrationVersion = commitHash
	}

	_, err := loc.Client.Call(t.Context(), "initialize", initParams)
	assert.NoError(t, err)

	waitForNetwork(engine)

	// Run optional setup function after initialization but before call to initialized.
	// This allows tests to, for example, pre-populate storage to be read by the initialized call.
	if preInitSetupFunc != nil {
		preInitSetupFunc(engine)
	}

	_, err = loc.Client.Call(t.Context(), "initialized", nil)
	assert.NoError(t, err)

	// Scanner init now runs in the background (IDE-2181). Wait for completion so smoke
	// tests observe the same post-init semantics as when initializedHandler was synchronous.
	types.WaitForLspInitialized(engine.GetConfiguration())
}

func getCurrentCommitHash(t *testing.T, workDir types.FilePath) string {
	t.Helper()
	r, err := git.PlainOpenWithOptions(string(workDir), &git.PlainOpenOptions{DetectDotGit: true})
	if err != nil {
		t.Logf("getCurrentCommitHash: could not open git repo at %s: %v", workDir, err)
		t.FailNow()
	}

	ref, err := r.Head()
	if err != nil {
		t.Logf("getCurrentCommitHash: could not read HEAD in %s: %v (returning empty hash)", workDir, err)
		return ""
	}

	return ref.Hash().String()
}

func textDocumentDidSave(t *testing.T, loc *server.Local, testPath types.FilePath) sglsp.DidSaveTextDocumentParams {
	t.Helper()
	didSaveParams := sglsp.DidSaveTextDocumentParams{
		TextDocument: sglsp.TextDocumentIdentifier{
			URI: uri.PathToUri(testPath),
		},
	}

	_, err := loc.Client.Call(t.Context(), "textDocument/didSave", didSaveParams)
	if err != nil {
		t.Fatal(err, "Call failed")
	}

	return didSaveParams
}

func addFakeDirAsWorkspaceFolder(t *testing.T, loc server.Local) (types.WorkspaceFolder, types.FilePath) {
	t.Helper()
	fakeDirFolderPath := types.FilePath(t.TempDir())
	fakeDirFolder := types.WorkspaceFolder{Uri: uri.PathToUri(fakeDirFolderPath), Name: "fake-dir"}

	addWorkSpaceFolder(t, loc, fakeDirFolder)

	return fakeDirFolder, fakeDirFolderPath
}

func sendModifiedFolderConfiguration(
	t *testing.T,
	engine workflow.Engine,
	loc server.Local,
	modification func(engine workflow.Engine, folderConfigs map[types.FilePath]*types.FolderConfig),
) {
	t.Helper()
	engineConfig := engine.GetConfiguration()

	// Build folder configs from the workspace, not from stale folderConfig
	ws := config.GetWorkspace(engineConfig)
	folderConfigs := make(map[types.FilePath]*types.FolderConfig)
	if ws != nil {
		for _, folder := range ws.Folders() {
			fc := config.GetFolderConfigFromEngine(engine, testutil.DefaultConfigResolver(engine), folder.Path(), engine.GetLogger())
			if fc != nil {
				folderConfigs[folder.Path()] = fc
			}
		}
	}

	// Capture pre-modification snapshots of prefix keys
	snapshots := make(map[types.FilePath]types.FolderConfigSnapshot)
	for fp := range folderConfigs {
		snapshots[fp] = types.ReadFolderConfigSnapshot(engineConfig, types.PathKey(fp))
	}

	// Apply the modification (writes to prefix keys)
	modification(engine, folderConfigs)

	// Build LspFolderConfigs from the MODIFIED prefix keys
	var lspConfigs []types.LspFolderConfig
	for fp, fc := range folderConfigs {
		fc.ConfigResolver = types.NewMinimalConfigResolver(engineConfig)
		lspConfig := fc.ToLspFolderConfig()
		if lspConfig != nil {
			if lspConfig.Settings == nil {
				lspConfig.Settings = make(map[string]*types.ConfigSetting)
			}
			lspConfig.Settings[types.SettingPreferredOrg] = &types.ConfigSetting{Value: fc.PreferredOrg(), Changed: true}
			lspConfig.Settings[types.SettingOrgSetByUser] = &types.ConfigSetting{Value: fc.OrgSetByUser(), Changed: true}
			lspConfigs = append(lspConfigs, *lspConfig)
		}

		// Restore prefix keys to pre-modification state so the server sees the diff
		oldSnap := snapshots[fp]
		fk := string(types.PathKey(fp))
		if fk != "" {
			types.SetPreferredOrgAndOrgSetByUser(engineConfig, types.FilePath(fk), oldSnap.PreferredOrg, oldSnap.OrgSetByUser)
		}
	}

	params := buildSmokeTestSettings(engine)
	params.Settings.FolderConfigs = lspConfigs
	sendConfigurationDidChange(t, loc, params)
}

func sendConfigurationDidChange(t *testing.T, loc server.Local, params types.DidChangeConfigurationParams) {
	t.Helper()
	_, err := loc.Client.Call(t.Context(), "workspace/didChangeConfiguration", params)
	require.NoError(t, err)
}

func addWorkSpaceFolder(t *testing.T, loc server.Local, f types.WorkspaceFolder) {
	t.Helper()
	_, err := loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{Added: []types.WorkspaceFolder{f}},
	})
	require.NoError(t, err)
}

func removeWorkSpaceFolder(t *testing.T, loc server.Local, f types.WorkspaceFolder) {
	t.Helper()
	_, err := loc.Client.Call(t.Context(), "workspace/didChangeWorkspaceFolders", types.DidChangeWorkspaceFoldersParams{
		Event: types.WorkspaceFoldersChangeEvent{Removed: []types.WorkspaceFolder{f}},
	})
	require.NoError(t, err)
}

const (
	monorepoRealScanProfileCPU         = "real_scan_cpu.pprof"
	monorepoRealScanProfileHeapBefore  = "real_scan_heap_before.pprof"
	monorepoRealScanProfileHeapAfter   = "real_scan_heap_after.pprof"
	monorepoRealScanProfileHeapSamples = "heap_samples.csv"
	monorepoRealScanHeapSampleInterval = 5 * time.Second
)

var monorepoRealScanPprofMu sync.Mutex

// withMonorepoRealScanPprof runs fn; if profileDir is non-empty, writes runtime/pprof CPU (whole fn) and heap snapshots before/after fn (for go tool pprof).
func withMonorepoRealScanPprof(t *testing.T, profileDir string, fn func()) {
	t.Helper()
	if profileDir == "" {
		fn()
		return
	}

	monorepoRealScanPprofMu.Lock()
	defer monorepoRealScanPprofMu.Unlock()

	require.NoError(t, os.MkdirAll(profileDir, 0o750))

	cpuPath := filepath.Join(profileDir, monorepoRealScanProfileCPU)
	heapBeforePath := filepath.Join(profileDir, monorepoRealScanProfileHeapBefore)
	heapAfterPath := filepath.Join(profileDir, monorepoRealScanProfileHeapAfter)
	heapSamplesPath := filepath.Join(profileDir, monorepoRealScanProfileHeapSamples)

	heapSamplesFile, openHeapSamplesErr := os.OpenFile(heapSamplesPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	require.NoError(t, openHeapSamplesErr)
	heapSamplesWriter := bufio.NewWriter(heapSamplesFile)
	require.NoError(t, writeMonorepoHeapSampleHeader(heapSamplesWriter))
	require.NoError(t, writeMonorepoHeapSample(heapSamplesWriter))

	done := make(chan struct{})
	heapErr := make(chan error, 1)
	var heapWg sync.WaitGroup
	var stopHeapSamples sync.Once
	heapWg.Add(1)
	go func() {
		defer heapWg.Done()
		ticker := time.NewTicker(monorepoRealScanHeapSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				heapErr <- writeMonorepoHeapSample(heapSamplesWriter)
				return
			case <-ticker.C:
				if sampleErr := writeMonorepoHeapSample(heapSamplesWriter); sampleErr != nil {
					heapErr <- sampleErr
					return
				}
				if flushErr := heapSamplesWriter.Flush(); flushErr != nil {
					heapErr <- flushErr
					return
				}
			}
		}
	}()
	defer func() {
		stopHeapSamples.Do(func() { close(done) })
		heapWg.Wait()
		select {
		case sampleErr := <-heapErr:
			require.NoError(t, sampleErr)
		default:
		}
		require.NoError(t, heapSamplesWriter.Flush())
		require.NoError(t, heapSamplesFile.Close())
	}()

	cpuFile, err := os.Create(cpuPath)
	require.NoError(t, err)
	if startCPUErr := pprof.StartCPUProfile(cpuFile); startCPUErr != nil {
		require.NoError(t, cpuFile.Close())
		require.NoError(t, startCPUErr)
	}
	defer func() {
		pprof.StopCPUProfile()
		_ = cpuFile.Close()
	}()

	runtime.GC()
	beforeFile, err := os.Create(heapBeforePath)
	require.NoError(t, err)
	require.NoError(t, pprof.WriteHeapProfile(beforeFile))
	require.NoError(t, beforeFile.Close())

	fn()

	runtime.GC()
	afterFile, err := os.Create(heapAfterPath)
	require.NoError(t, err)
	require.NoError(t, pprof.WriteHeapProfile(afterFile))
	require.NoError(t, afterFile.Close())

	t.Logf("monorepo real-scan profiles: cpu=%s heap_before=%s heap_after=%s heap_samples=%s", cpuPath, heapBeforePath, heapAfterPath, heapSamplesPath)
}

func writeMonorepoHeapSampleHeader(w *bufio.Writer) error {
	_, err := w.WriteString("unix_ns,heap_sys_bytes,heap_inuse_bytes,heap_alloc_bytes\n")
	return err
}

func writeMonorepoHeapSample(w *bufio.Writer) error {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	_, err := fmt.Fprintf(w, "%d,%d,%d,%d\n", time.Now().UnixNano(), ms.HeapSys, ms.HeapInuse, ms.HeapAlloc)
	return err
}

// monorepoPerLeafDiagnosticCoverageMaxLeaves caps how many code_* + oss_* leaves we require
// diagnostics for; above this, products may aggregate or omit paths and the check would be flaky.
const monorepoPerLeafDiagnosticCoverageMaxLeaves = 100

// monorepoRealScanPhaseMaxWait bounds waits for the full 500+500 fixture (working dir + reference OSS, large SARIF).
const monorepoRealScanPhaseMaxWait = 90 * time.Minute

// monorepoRealScanHarness holds state for Test_SmokeRealScanMonorepoFixture.
type monorepoRealScanHarness struct {
	cloneTarget         types.FilePath
	codeLeafFolders     int
	ossLeafFolders      int
	engine              workflow.Engine
	tokenService        *config.TokenServiceImpl
	loc                 server.Local
	jsonRPCRecorder     *testsupport.JsonRPCRecorder
	scanStateAggregator scanstates.Aggregator
}

func setupMonorepoRealScanHarness(t *testing.T) *monorepoRealScanHarness {
	t.Helper()
	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_2")
	nCode, nOSS := monorepoBenchmarkFixtureScale(t)

	parent := types.FilePath(testutil.TempDirWithRetry(t))
	repoDir := filepath.Join(string(parent), "1")
	require.NoError(t, os.MkdirAll(repoDir, 0o755))
	require.NoError(t, benchmark.GenerateMonorepoFixtureCounts(t, repoDir, nCode, nOSS))
	initializeGitRepoForMonorepoBenchmark(t, repoDir)
	benchmark.AssertMonorepoFixtureLayout(t, repoDir, nCode, nOSS)
	cloneTarget := types.FilePath(repoDir)

	// The benchmark defaults to prod. Passing it per-server keeps it out of the process
	// environment, where it would leak into every other test in the binary.
	endpoint := os.Getenv("SNYK_API")
	if endpoint == "" {
		endpoint = "https://api.snyk.io"
	}

	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI(), WithAPIEndpoint(endpoint))
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykCodeEnabled), true)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykOssEnabled), true)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingSnykIacEnabled), false)

	// Register after setupServer so this cleanup runs before shutdown (LIFO); capture aggregator
	// from deps so it remains valid after shutdown.
	scanAgg := deps.ScanStateAggregator
	require.NotNil(t, scanAgg)
	t.Cleanup(func() {
		waitForAllScansToComplete(t, scanAgg)
	})

	initParams := prepareInitParams(t, cloneTarget, engine)
	ensureInitialized(t, engine, tokenService, loc, initParams, nil)

	return &monorepoRealScanHarness{
		cloneTarget:         cloneTarget,
		codeLeafFolders:     nCode,
		ossLeafFolders:      nOSS,
		engine:              engine,
		tokenService:        tokenService,
		loc:                 loc,
		jsonRPCRecorder:     jsonRPCRecorder,
		scanStateAggregator: scanAgg,
	}
}

func runMonorepoRealScanScanPhase(t *testing.T, h *monorepoRealScanHarness) {
	t.Helper()
	waitUntilWorkspaceFolderScanned(t, string(h.cloneTarget), h.engine, monorepoRealScanPhaseMaxWait, true)
	checkForScanParamsWithMaxWait(t, h.jsonRPCRecorder, string(h.cloneTarget), product.ProductCode, monorepoRealScanPhaseMaxWait)
	checkForScanParamsWithMaxWait(t, h.jsonRPCRecorder, string(h.cloneTarget), product.ProductOpenSource, monorepoRealScanPhaseMaxWait)

	require.Eventually(t, func() bool {
		codeIssues := getIssueListFromPublishDiagnosticsNotification(t, h.jsonRPCRecorder, product.ProductCode, h.cloneTarget)
		ossIssues := getIssueListFromPublishDiagnosticsNotification(t, h.jsonRPCRecorder, product.ProductOpenSource, h.cloneTarget)
		return len(codeIssues) > 0 && len(ossIssues) > 0
	}, monorepoRealScanPhaseMaxWait, time.Millisecond, "expected Snyk Code and OSS diagnostics for fixture workspace")

	if h.codeLeafFolders+h.ossLeafFolders <= monorepoPerLeafDiagnosticCoverageMaxLeaves {
		require.Eventually(t, func() bool {
			return monorepoLeafFoldersHaveMatchingDiagnostics(h.jsonRPCRecorder, h.cloneTarget, h.codeLeafFolders, h.ossLeafFolders)
		}, monorepoRealScanPhaseMaxWait, time.Millisecond,
			"expected at least one publishDiagnostics URI under each code_* and oss_* leaf for the matching product")
	} else {
		t.Logf("skipping per-leaf diagnostic coverage (code+oss leaves=%d > %d); disk layout was verified in harness",
			h.codeLeafFolders+h.ossLeafFolders, monorepoPerLeafDiagnosticCoverageMaxLeaves)
	}

	waitUntilDeltaScanComplete(t, h.scanStateAggregator, monorepoRealScanPhaseMaxWait, true)

	if os.Getenv(testsupport.BenchmarkRealScanMonorepoProfileDirEnvVar) != "" {
		waitForAllScansToComplete(t, h.scanStateAggregator)
		h.jsonRPCRecorder.DrainRecordedTrafficForProfiling()
		runtime.GC()
	}
}

func monorepoCollectDiagnosticPathsBySource(jsonRPCRecorder *testsupport.JsonRPCRecorder, workspaceRoot types.FilePath) (codePaths, ossPaths map[types.FilePath]struct{}) {
	codePaths = make(map[types.FilePath]struct{})
	ossPaths = make(map[types.FilePath]struct{})
	for _, n := range jsonRPCRecorder.FindNotificationsByMethod("textDocument/publishDiagnostics") {
		var params types.PublishDiagnosticsParams
		_ = n.UnmarshalParams(&params)
		fp := uri.PathFromUri(params.URI)
		if !uri.FolderContains(workspaceRoot, fp) {
			continue
		}
		for _, diagnostic := range params.Diagnostics {
			diagnosticCode, ok := diagnostic.Code.(string)
			if ok && diagnosticCode == "Snyk Error" {
				continue
			}
			switch diagnostic.Source {
			case string(product.ProductCode):
				codePaths[fp] = struct{}{}
			case string(product.ProductOpenSource):
				ossPaths[fp] = struct{}{}
			}
		}
	}
	return codePaths, ossPaths
}

func monorepoLeafFolderHasDiagnostics(leafRoot types.FilePath, paths map[types.FilePath]struct{}) bool {
	for p := range paths {
		if uri.FolderContains(leafRoot, p) {
			return true
		}
	}
	return false
}

func monorepoLeafFoldersHaveMatchingDiagnostics(jsonRPCRecorder *testsupport.JsonRPCRecorder, workspaceRoot types.FilePath, nCode, nOSS int) bool {
	codePaths, ossPaths := monorepoCollectDiagnosticPathsBySource(jsonRPCRecorder, workspaceRoot)
	for i := range nCode {
		leaf := types.FilePath(filepath.Join(string(workspaceRoot), fmt.Sprintf("code_%03d", i)))
		if !monorepoLeafFolderHasDiagnostics(leaf, codePaths) {
			return false
		}
	}
	for i := range nOSS {
		leaf := types.FilePath(filepath.Join(string(workspaceRoot), fmt.Sprintf("oss_%03d", i)))
		if !monorepoLeafFolderHasDiagnostics(leaf, ossPaths) {
			return false
		}
	}
	return true
}

// Test_SmokeRealScanMonorepoFixture runs the real LS + Snyk Code + OSS (+ IaC) pipeline against the generated monorepo fixture (benchmark package).
// Opt-in: set SMOKE_TESTS=1 and BENCHMARK_REAL_SCAN_MONOREPO=1 (see testsupport.BenchmarkRealScanMonorepoEnvVar).
func Test_SmokeRealScanMonorepoFixture(t *testing.T) {
	testsupport.SkipUnlessBenchmarkRealScanMonorepo(t)

	h := setupMonorepoRealScanHarness(t)
	withMonorepoRealScanPprof(t, os.Getenv(testsupport.BenchmarkRealScanMonorepoProfileDirEnvVar), func() {
		runMonorepoRealScanScanPhase(t, h)
	})
}

func monorepoBenchmarkFixtureScale(t *testing.T) (codeFolders, ossFolders int) {
	t.Helper()
	if os.Getenv("BENCHMARK_REALSCAN_FULL_FIXTURE") == "1" {
		return benchmark.CodeFolderCount, benchmark.OSSFolderCount
	}
	nCode, nOSS := 2, 2
	if v := os.Getenv("BENCHMARK_REALSCAN_FIXTURE_CODE"); v != "" {
		parsed, err := strconv.Atoi(v)
		require.NoError(t, err, "BENCHMARK_REALSCAN_FIXTURE_CODE")
		require.Greater(t, parsed, 0, "BENCHMARK_REALSCAN_FIXTURE_CODE must be > 0")
		nCode = parsed
	}
	if v := os.Getenv("BENCHMARK_REALSCAN_FIXTURE_OSS"); v != "" {
		parsed, err := strconv.Atoi(v)
		require.NoError(t, err, "BENCHMARK_REALSCAN_FIXTURE_OSS")
		require.Greater(t, parsed, 0, "BENCHMARK_REALSCAN_FIXTURE_OSS must be > 0")
		nOSS = parsed
	}
	return nCode, nOSS
}

func initializeGitRepoForMonorepoBenchmark(t *testing.T, repoDir string) {
	t.Helper()
	cmd := gitCommandForMonorepoBenchmark(repoDir, "init", "--initial-branch=main")
	require.NoError(t, cmd.Run())

	cmd = gitCommandForMonorepoBenchmark(repoDir, "config", "commit.gpgsign", "false")
	require.NoError(t, cmd.Run())

	cmd = gitCommandForMonorepoBenchmark(repoDir, "add", ".")
	require.NoError(t, cmd.Run())

	cmd = gitCommandForMonorepoBenchmark(repoDir, "commit", "-m", "initial")
	cmd.Env = append(cmd.Env,
		"GIT_AUTHOR_NAME=Snyk LS Test",
		"GIT_AUTHOR_EMAIL=snyk-ls-test@example.invalid",
		"GIT_COMMITTER_NAME=Snyk LS Test",
		"GIT_COMMITTER_EMAIL=snyk-ls-test@example.invalid",
	)
	require.NoError(t, cmd.Run())
}

func gitCommandForMonorepoBenchmark(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", testsupport.GitUnsigned(args...)...)
	cmd.Dir = dir
	cmd.Env = testsupport.GitEnvWithoutInheritedRepoConfig(os.Environ())
	return cmd
}

// substituteRemyFlow registers a stub "fix" workflow on the engine that shells
// out to the preview CLI binary (`snyk fix --agentic --experimental
// --auto-approve`). This mirrors the substituteDepGraphFlow pattern: the
// preview CLI always bundles the remy extension, so the stub makes the
// workflow available without importing the private remy-cli-extension module.
//
// When the engine is not already on the preview channel, a preview CLI is
// downloaded into a test-scoped temp dir. The engine's SettingCliPath is
// restored to its original value after download so that scans continue to use
// whichever CLI was already installed.
func substituteRemyFlow(t *testing.T, engine workflow.Engine) {
	t.Helper()
	conf := engine.GetConfiguration()

	// Offer the remediation code action / command: both are gated behind this flag
	// (codeaction.go and server capabilities). Without it the Remy quick-fix action is
	// never surfaced and the remediation smoke tests cannot observe the flow.
	conf.Set("remediation_agent_enabled", true)

	// Always download the preview CLI into a test-scoped temp dir.
	// getDistributionChannel reads engine.GetRuntimeInfo().GetVersion(), not config,
	// so channel cannot be overridden via conf.Set — call GetLatestReleaseByChannel directly.
	origCLIPath := types.GetGlobalString(conf, types.SettingCliPath)
	previewDir := t.TempDir()
	discovery := &install.Discovery{}
	previewCLIPath := filepath.Join(previewDir, discovery.ExecutableName(false))

	// Point SettingCliPath at the preview dir so the downloader writes there.
	conf.Set(configresolver.UserGlobalKey(types.SettingCliPath), previewCLIPath)
	er := error_reporting.NewTestErrorReporter(engine)
	cliRelease := install.NewCLIRelease(engine, func() *http.Client { return http.DefaultClient })
	release, err := cliRelease.GetLatestReleaseByChannel("preview", false)
	if err != nil {
		t.Skipf("skipping: preview CLI release fetch failed (no network?): %v", err)
	}
	downloader := install.NewDownloader(engine, er, func() *http.Client { return http.DefaultClient }, testutil.NewDrainedProgressTracker())
	if _, err = downloader.Download(release, previewCLIPath, false); err != nil {
		t.Skipf("skipping: preview CLI download failed (no network?): %v", err)
	}

	// Restore the original CLI path so scans continue to use the already-installed stable CLI.
	conf.Set(configresolver.UserGlobalKey(types.SettingCliPath), origCLIPath)

	remyWorkflowID := workflow.NewWorkflowIdentifier("fix")
	flagset := workflow.ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	callback := func(invocation workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
		dirs := invocation.GetConfiguration().GetStringSlice(configuration.INPUT_DIRECTORY)
		if len(dirs) == 0 {
			return nil, fmt.Errorf("remy substitute: INPUT_DIRECTORY not set")
		}
		contentRoot := dirs[0]
		// --sast selects the Snyk Code agentic fix flow. The CLI requires an explicit
		// product flow (--sast/--sca); without one it prints "No product selected" and
		// exits 0 without changing any files. Both remediation smoke tests scan Code
		// (enableOnlyProducts(ProductCode)), so Code is the flow to run.
		cmd := exec.CommandContext(t.Context(), previewCLIPath,
			"fix", contentRoot,
			"--agentic", "--sast", "--experimental", "--auto-approve",
		)
		cmd.Dir = contentRoot
		cmd.Env = os.Environ()
		out, err := cmd.CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("remy substitute: snyk fix --agentic failed: %w\n%s", err, out)
		}
		return nil, nil
	}
	_, regErr := engine.Register(remyWorkflowID, flagset, callback)
	require.NoError(t, regErr)
}

// Test_Smoke_RemediationAgent_CodeAction verifies the full LSP code-action
// roundtrip for the quickfix.snyk.remediationAgent action (SMOKE-001).
//
// It clones a real repo, waits for Snyk Code scan, then resolves the Remy code
// action across the fixable findings. The folder-wide remy fix changes only a
// subset of files and snyk-ls filters each resolved action to the finding's own
// file, so it confirms the protocol shape (deferred, kind set, UUID present) and
// that at least one fixable finding resolves to a WorkspaceEdit with a change.
//
// Skips only when LLM credentials are absent — set ANTHROPIC_API_KEY or
// OPENAI_API_KEY. The preview CLI always bundles the remy extension, so
// credential absence is the only legitimate reason to skip.
func Test_Smoke_RemediationAgent_CodeAction(t *testing.T) {
	if os.Getenv("ANTHROPIC_API_KEY") == "" && os.Getenv("OPENAI_API_KEY") == "" {
		t.Skip("skipping Remy smoke test: LLM credentials not available — set ANTHROPIC_API_KEY or OPENAI_API_KEY")
	}

	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_4")

	repoTempDir := types.FilePath(testutil.TempDirWithRetry(t))
	loc, jsonRPCRecorder, _ := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductCode)

	cloneTargetDir := setupRepoAndInitializeInDir(t, repoTempDir, testsupport.NodejsGoof, "0336589", loc, engine, tokenService)
	substituteRemyFlow(t, engine)

	waitForScan(t, string(cloneTargetDir), engine)
	checkForScanParams(t, jsonRPCRecorder, string(cloneTargetDir), product.ProductCode)

	issueList := getIssueListFromPublishDiagnosticsNotification(t, jsonRPCRecorder, product.ProductCode, cloneTargetDir)
	require.NotEmpty(t, issueList, "expected at least one Snyk Code issue in scan results")

	// Collect every fixable (hasAIFix) finding. The remy "fix" workflow fixes the
	// whole folder, changing a subset of files; snyk-ls then filters each resolved
	// code action down to the finding's own file. A given finding therefore yields
	// an edit only when remy actually changed that file — so we resolve the remy
	// action for each fixable finding until one lands in a changed file. remy runs
	// once (on the first resolve); resolutions for the other changed files are then
	// served from the provider's cache.
	var fixable []types.ScanIssue
	for i := range issueList {
		data, ok := issueList[i].AdditionalData.(map[string]interface{})
		if ok && data["hasAIFix"] == true {
			fixable = append(fixable, issueList[i])
		}
	}
	require.NotEmpty(t, fixable, "expected at least one fixable (hasAIFix) Code issue in scan results")

	var shapeChecked, sawEdit bool
	for i := range fixable {
		// --- list phase ---
		response, err := loc.Client.Call(t.Context(), "textDocument/codeAction", sglsp.CodeActionParams{
			TextDocument: sglsp.TextDocumentIdentifier{URI: uri.PathToUri(fixable[i].FilePath)},
			Range:        fixable[i].Range,
		})
		require.NoError(t, err)

		var actions []types.LSPCodeAction
		require.NoError(t, response.UnmarshalResult(&actions))

		var remyAction *types.LSPCodeAction
		for j := range actions {
			if actions[j].Kind == types.RemediationAgentQuickFix {
				remyAction = &actions[j]
				break
			}
		}
		if remyAction == nil {
			continue
		}
		// Verify the protocol shape once: the action is deferred (no inline edit at
		// list time) and carries a resolve UUID in Data.
		if !shapeChecked {
			assert.Nil(t, remyAction.Edit, "Remy action must carry no edit at list time (deferred)")
			assert.NotNil(t, remyAction.Data, "Remy action must carry a resolve UUID in Data")
			shapeChecked = true
		}

		// --- resolve phase ---
		resolveResponse, err := loc.Client.Call(t.Context(), "codeAction/resolve", remyAction)
		require.NoError(t, err)

		var resolved types.LSPCodeAction
		require.NoError(t, resolveResponse.UnmarshalResult(&resolved))
		if resolved.Edit == nil || len(resolved.Edit.Changes) == 0 {
			// remy did not change this finding's file; try the next fixable finding.
			continue
		}

		// The path delivered an edit — assert it is correctly scoped. snyk-ls must
		// filter the folder-wide remy fix down to EXACTLY this finding's own file
		// (not the other files remy also changed), keyed to that file, with real
		// text edits.
		assert.Equal(t, types.RemediationAgentQuickFix, resolved.Kind, "resolved action must preserve kind")
		require.Len(t, resolved.Edit.Changes, 1,
			"resolved edit must be filtered to exactly the finding's file, not the whole folder")
		fileURI := string(uri.PathToUri(fixable[i].FilePath))
		editsForFile, keyed := resolved.Edit.Changes[fileURI]
		require.True(t, keyed, "resolved edit must be keyed to the finding's own file %s", fixable[i].FilePath)
		assert.NotEmpty(t, editsForFile, "resolved edit for the finding's file must contain at least one text edit")
		sawEdit = true
		break
	}
	require.True(t, shapeChecked, "expected a Remy code action to be offered for at least one fixable finding")
	require.True(t, sawEdit,
		"expected the remediation code-action path to deliver an edit for at least one fixable finding")
}

// Test_Smoke_RemediationAgent_FixFolder verifies the full LSP command roundtrip
// for snyk.remediationAgent.fixFolder — the folder-wide agentic fix command.
//
// It clones a real repo, registers the preview-CLI remy "fix" workflow, invokes
// the command via workspace/executeCommand, and asserts the executeCommand
// response body is a FolderFixResult with at least one file entry whose Diff is
// non-empty and whose WorktreePath exists on disk. No workspace/applyEdit
// callback must be sent (the apply step has been removed — the daemon lands
// changes by copying from the returned worktree path).
//
// Skips only when LLM credentials are absent — set ANTHROPIC_API_KEY or
// OPENAI_API_KEY. The preview CLI always bundles the remy extension, so
// credential absence is the only legitimate reason to skip.
func Test_Smoke_RemediationAgent_FixFolder(t *testing.T) {
	if os.Getenv("ANTHROPIC_API_KEY") == "" && os.Getenv("OPENAI_API_KEY") == "" {
		t.Skip("skipping Remy smoke test: LLM credentials not available — set ANTHROPIC_API_KEY or OPENAI_API_KEY")
	}

	engine, tokenService := testutil.SmokeTestWithEngine(t, "", "SMOKE_SHARD_4")

	repoTempDir := types.FilePath(testutil.TempDirWithRetry(t))
	loc, jsonRPCRecorder, deps := setupServer(t, engine, tokenService, WithRealDI())
	enableOnlyProducts(t, engine, product.ProductCode)

	// Register the scan-completion cleanup so temp-dir removal races with in-flight
	// HTTP requests are avoided (same pattern as setupRepoAndInitializeInDir).
	t.Cleanup(func() {
		waitForAllScansToComplete(t, deps.ScanStateAggregator)
	})
	cloneTargetDir := copyGoofDirInto(t, string(repoTempDir))

	// Build init params with workspace.applyEdit=true so that IF the fixFolder path
	// accidentally sends workspace/applyEdit, handleApplyWorkspaceEdit passes the
	// capability guard and srv.Callback reaches jsonRPCRecorder — making
	// assert.Empty(FindCallbacksByMethod("workspace/applyEdit")) non-vacuous.
	initParams := prepareInitParams(t, cloneTargetDir, engine)
	initParams.Capabilities.Workspace.ApplyEdit = true
	ensureInitialized(t, engine, tokenService, loc, initParams, nil)

	substituteRemyFlow(t, engine)

	// Invoke the command end-to-end. It is blocking: the call returns only after
	// remy has finished fixing the folder. The response body is now a
	// FolderFixResult (not null) carrying per-file results.
	response, err := loc.Client.Call(t.Context(), "workspace/executeCommand", sglsp.ExecuteCommandParams{
		Command:   types.RemediationAgentFixFolderCommand,
		Arguments: []any{string(uri.PathToUri(cloneTargetDir))},
	})
	require.NoError(t, err, "fixFolder command must execute the full flow without error")

	// Parse the executeCommand response body into FolderFixResult.
	var result types.FolderFixResult
	require.NoError(t, response.UnmarshalResult(&result),
		"fixFolder response must unmarshal into types.FolderFixResult")

	// Assert at least one file was fixed with a non-empty Diff and, for edit
	// entries, a WorktreePath that exists on disk under the clone directory.
	// Deletion entries have an empty WorktreePath by design; that is also valid.
	require.NotEmpty(t, result.Files,
		"fixFolder must return at least one file result on NodejsGoof with LLM creds")

	separator := string(filepath.Separator)
	cloneTargetDirStr := string(cloneTargetDir)
	var sawValidEntry bool
	for _, f := range result.Files {
		if f.Diff == "" {
			continue
		}
		if f.WorktreePath == "" {
			// Valid deletion entry: file was removed by the fix.
			sawValidEntry = true
			break
		}
		// Edit entry: worktree file must exist on disk and be located under the
		// clone directory (not a stale or leaked path from a prior run).
		_, statErr := os.Stat(f.WorktreePath)
		if statErr == nil && strings.HasPrefix(f.WorktreePath, cloneTargetDirStr+separator) {
			sawValidEntry = true
			break
		}
	}
	assert.True(t, sawValidEntry,
		"at least one file result must have a non-empty Diff and, for edit entries, "+
			"a WorktreePath that exists on disk under the clone directory")

	// Regression guard: no workspace/applyEdit callback must have been recorded.
	// The apply step is removed — the LS no longer applies changes itself.
	applyEditCallbacks := jsonRPCRecorder.FindCallbacksByMethod("workspace/applyEdit")
	assert.Empty(t, applyEditCallbacks,
		"fixFolder must NOT send workspace/applyEdit (apply step removed)")
}
