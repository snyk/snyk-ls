/*
 * © 2024-2025 Snyk Limited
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

package oss

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/infrastructure/cli"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/infrastructure/learn"
	"github.com/snyk/snyk-ls/infrastructure/learn/mock_learn"
	ctx2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/notification"
	"github.com/snyk/snyk-ls/internal/observability/error_reporting"
	"github.com/snyk/snyk-ls/internal/observability/performance"
	"github.com/snyk/snyk-ls/internal/progress"
	"github.com/snyk/snyk-ls/internal/scans"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
)

// folderConfigWithFlags creates a FolderConfig with the given feature flags set via configuration.
func folderConfigWithFlags(flags map[string]bool) *types.FolderConfig {
	prefixKeyConf := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	fs := pflag.NewFlagSet("cli-scanner-test", pflag.ContinueOnError)
	types.RegisterAllConfigurations(fs)
	_ = prefixKeyConf.AddFlagSet(fs)
	fm := workflow.ConfigurationOptionsFromFlagset(fs)
	logger := zerolog.Nop()
	resolver := types.NewConfigResolver(&logger)
	resolver.SetPrefixKeyResolver(configresolver.New(prefixKeyConf, fm), prefixKeyConf, fm)
	fc := &types.FolderConfig{
		FolderPath:     "/test",
		ConfigResolver: resolver,
	}
	for flag, val := range flags {
		fc.SetFeatureFlag(flag, val)
	}
	return fc
}

func TestCLIScanner_getAbsTargetFilePathForPackageManagers(t *testing.T) {
	testCases := []struct {
		name                       string
		displayTargetFile          string
		workDir                    string
		displayTargetFileInWorkDir string
		path                       string
		expected                   string
	}{
		{
			name:              "NPM root directory",
			displayTargetFile: "package-lock.json",
			workDir:           "/Users/cata/git/playground/juice-shop", // if we mock the workDir
			path:              "/Users/cata/git/playground/juice-shop",
			expected:          "/Users/cata/git/playground/juice-shop/package.json",
		},
		{
			name:                       "NPM sub directory",
			displayTargetFile:          "frontend/package.json",
			displayTargetFileInWorkDir: "package.json",
			workDir:                    "/Users/cata/git/playground/juice-shop", // if we mock the workDir
			path:                       "/Users/cata/git/playground/juice-shop",
			expected:                   "/Users/cata/git/playground/juice-shop/frontend/package.json",
		},
		{
			name:              "Poetry Sub Project (below the working directory)",
			displayTargetFile: "poetry-sample/pyproject.toml",
			workDir:           "/Users/cata/git/playground/python-goof",
			path:              "/Users/cata/git/playground/python-goof",
			expected:          "/Users/cata/git/playground/python-goof/poetry-sample/pyproject.toml",
		},
		{
			name:                       "Gradle multi-module",
			displayTargetFile:          "build.gradle",
			displayTargetFileInWorkDir: "build.gradle",
			workDir:                    "/Users/bdoetsch/workspace/gradle-multi-module",
			path:                       "/Users/bdoetsch/workspace/gradle-multi-module/sample-api",
			expected:                   "/Users/bdoetsch/workspace/gradle-multi-module/sample-api/build.gradle",
		},
		{
			name:              "Go Modules deeply nested",
			displayTargetFile: "build/resources/test/test-fixtures/oss/annotator/go.mod",
			workDir:           "/Users/cata/git/snyk/hammerhead/snyk-intellij-plugin",
			path:              "/Users/cata/git/snyk/hammerhead/snyk-intellij-plugin",
			expected:          "/Users/cata/git/snyk/hammerhead/snyk-intellij-plugin/build/resources/test/test-fixtures/oss/annotator/go.mod",
		},
		{
			name:              "Maven test fixtures",
			displayTargetFile: "src/test/resources/test-fixtures/oss/annotator/pom.xml",
			workDir:           "/Users/cata/git/snyk/hammerhead/snyk-intellij-plugin",
			path:              "/Users/cata/git/snyk/hammerhead/snyk-intellij-plugin",
			expected:          "/Users/cata/git/snyk/hammerhead/snyk-intellij-plugin/src/test/resources/test-fixtures/oss/annotator/pom.xml",
		},
		{
			name:              "Gemfile deep below working dir",
			displayTargetFile: ".bin/pact/lib/vendor/Gemfile.lock",
			workDir:           "/Users/bdoetsch/workspace/snyk-ls",
			path:              "/Users/bdoetsch/workspace/snyk-ls/.bin/pact/lib/vendor",
			expected:          "/Users/bdoetsch/workspace/snyk-ls/.bin/pact/lib/vendor/Gemfile",
		},
		{
			name:              "(win) NPM root directory",
			displayTargetFile: "package-lock.json",
			workDir:           "C:\\a\\cata\\git\\playground\\juice-shop",
			path:              "C:\\a\\cata\\git\\playground\\juice-shop",
			expected:          "C:\\a\\cata\\git\\playground\\juice-shop\\package.json",
		},
		{
			name:              "(win) Poetry Sub Project (below the working directory)",
			displayTargetFile: "poetry-sample\\pyproject.toml",
			workDir:           "C:\\a\\cata\\git\\playground\\python-goof",
			path:              "C:\\a\\cata\\git\\playground\\python-goof",
			expected:          "C:\\a\\cata\\git\\playground\\python-goof\\poetry-sample\\pyproject.toml",
		},
		{
			name:              "(win) Gradle multi-module",
			displayTargetFile: "build.gradle",
			workDir:           "C:\\a\\bdoetsch\\workspace\\gradle-multi-module",
			path:              "C:\\a\\bdoetsch\\workspace\\gradle-multi-module\\sample-api",
			expected:          "C:\\a\\bdoetsch\\workspace\\gradle-multi-module\\sample-api\\build.gradle",
		},
		{
			name:              "(win) Go Modules deeply nested",
			displayTargetFile: "build\\resources\\test\\test-fixtures\\oss\\annotator\\go.mod",
			workDir:           "C:\\a\\cata\\git\\snyk\\hammerhead\\snyk-intellij-plugin",
			path:              "C:\\a\\cata\\git\\snyk\\hammerhead\\snyk-intellij-plugin",
			expected:          "C:\\a\\cata\\git\\snyk\\hammerhead\\snyk-intellij-plugin\\build\\resources\\test\\test-fixtures\\oss\\annotator\\go.mod",
		},
		{
			name:              "(win) Maven test fixtures",
			displayTargetFile: "src\\test\\resources\\test-fixtures\\oss\\annotator\\pom.xml",
			workDir:           "C:\\a\\cata\\git\\snyk\\hammerhead\\snyk-intellij-plugin",
			path:              "C:\\a\\cata\\git\\snyk\\hammerhead\\snyk-intellij-plugin",
			expected:          "C:\\a\\cata\\git\\snyk\\hammerhead\\snyk-intellij-plugin\\src\\test\\resources\\test-fixtures\\oss\\annotator\\pom.xml",
		},
		{
			name:              "(win) Gemfile deep below working dir",
			displayTargetFile: ".bin\\pact\\lib\\vendor\\Gemfile.lock",
			workDir:           "C:\\Users\\bdoetsch\\workspace\\snyk-ls",
			path:              "C:\\Users\\bdoetsch\\workspace\\snyk-ls\\.bin\\pact\\lib\\vendor",
			expected:          "C:\\Users\\bdoetsch\\workspace\\snyk-ls\\.bin\\pact\\lib\\vendor\\Gemfile",
		},
	}

	engine := testutil.UnitTest(t)
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			skipReason := "filepath is os dependent"
			prefix := "C:"
			if strings.HasPrefix(tc.workDir, prefix) {
				testsupport.OnlyOnWindows(t, skipReason)
			} else {
				testsupport.NotOnWindows(t, skipReason)
			}

			base := t.TempDir()
			adjustedExpected, _ := strings.CutPrefix(tc.expected, prefix)
			adjustedWorkDir, _ := strings.CutPrefix(tc.workDir, prefix)
			adjustedPath, _ := strings.CutPrefix(tc.path, prefix)
			expected := types.FilePath(filepath.Join(base, adjustedExpected))
			dir := filepath.Dir(string(expected))
			require.NoError(t, os.MkdirAll(dir, 0770))
			require.NoError(t, os.WriteFile(string(expected), []byte(expected), 0666))
			if tc.displayTargetFileInWorkDir != "" {
				absFile := filepath.Join(base, adjustedWorkDir, tc.displayTargetFileInWorkDir)
				require.NoError(t, os.WriteFile(absFile, []byte(tc.displayTargetFileInWorkDir), 0666))
			}

			actual := getAbsTargetFilePath(
				engine.GetLogger(),
				filepath.Join(base, adjustedPath),
				tc.displayTargetFile,
				types.FilePath(filepath.Join(base, adjustedWorkDir)),
				types.FilePath(filepath.Join(base, adjustedPath)),
			)
			assert.Equal(t, expected, actual)
		})
	}
}

func TestGetAbsTargetFilePath_FallbackAndNonFallbackCases(t *testing.T) {
	testsupport.NotOnWindows(t, "filepath is os dependent")
	engine := testutil.UnitTest(t)
	logger := engine.GetLogger()

	t.Run("falls back to context path when basename matches and all stats fail", func(t *testing.T) {
		// workDir has no package.json → all stat heuristics fail.
		// context path has matching basename → should be returned.
		workDir := t.TempDir()
		contextPath := types.FilePath(filepath.Join(t.TempDir(), "package.json"))

		actual := getAbsTargetFilePath(logger, "", "package.json", types.FilePath(workDir), contextPath)

		assert.Equal(t, contextPath, actual)
	})

	t.Run("does not fall back to context path when basenames differ", func(t *testing.T) {
		// context path basename ("goof") differs from displayTargetFile ("package.json").
		// Must not mis-attribute the issue to the workspace root.
		workDir := t.TempDir()
		contextPath := types.FilePath(filepath.Join(t.TempDir(), "goof"))

		actual := getAbsTargetFilePath(logger, "", "package.json", types.FilePath(workDir), contextPath)

		assert.Equal(t, types.FilePath(filepath.Join(workDir, "package.json")), actual)
	})
}

func TestGetAbsTargetFilePath_DeclaredModuleWithoutFile(t *testing.T) {
	testsupport.NotOnWindows(t, "filepath is os dependent")
	logger := testutil.UnitTest(t).GetLogger()

	tests := []struct {
		name              string
		displayTargetFile string
		scanRoot          func(t *testing.T, workDir string) string
		contextIsWorkDir  bool
		expected          string // relative to workDir; "" means no path
	}{
		{"scan root is workDir", "frontend/build.gradle",
			func(_ *testing.T, w string) string { return w }, false, "frontend/build.gradle"},
		{"scan root is a sub dir of workDir", "frontend/build.gradle",
			func(t *testing.T, w string) string {
				t.Helper()
				p := filepath.Join(w, "sub")
				require.NoError(t, os.MkdirAll(p, 0o755))
				return p
			}, false, "sub/frontend/build.gradle"},
		{"scan path is a manifest file", "frontend/build.gradle",
			func(t *testing.T, w string) string {
				t.Helper()
				p := filepath.Join(w, "package.json")
				require.NoError(t, os.WriteFile(p, []byte("{}"), 0o644))
				return p
			}, false, "frontend/build.gradle"},
		{"scan root is outside workDir", "frontend/build.gradle",
			func(t *testing.T, _ string) string {
				t.Helper()
				return t.TempDir()
			}, true, "frontend/build.gradle"},
		{"relative path escapes workDir", "../other/build.gradle",
			func(_ *testing.T, w string) string { return w }, false, ""},
		{"nested relative path escapes workDir", "cli/../../other/build.gradle",
			func(_ *testing.T, w string) string { return w }, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			workDir := t.TempDir()
			root := tc.scanRoot(t, workDir)

			contextPath := root
			if tc.contextIsWorkDir {
				contextPath = workDir
			}

			actual := getAbsTargetFilePath(logger, root, tc.displayTargetFile, types.FilePath(workDir), types.FilePath(contextPath))

			expected := types.FilePath("")
			if tc.expected != "" {
				expected = types.FilePath(filepath.Join(workDir, tc.expected))
			}
			assert.Equal(t, expected, actual)
		})
	}
}

func TestCLIScanner_prepareScanCommand_RemovesAllProjectsParam(t *testing.T) {
	engine := testutil.UnitTest(t)

	// Setup test CLI executor
	cliExecutor := cli.NewTestExecutorWithResponse(engine, "{}")

	// Setup the scanner with necessary dependencies
	instrumentor := performance.NewInstrumentor()
	errorReporter := error_reporting.NewTestErrorReporter(engine)
	learnMock := mock_learn.NewMockService(gomock.NewController(t))
	notifier := notification.NewMockNotifier()

	cliScanner := &CLIScanner{
		engine:            engine,
		cli:               cliExecutor,
		instrumentor:      instrumentor,
		errorReporter:     errorReporter,
		learnService:      learnMock,
		notifier:          notifier,
		configResolver:    defaultResolver(t, engine),
		mutex:             &sync.RWMutex{},
		inlineValueMutex:  &sync.RWMutex{},
		packageScanMutex:  &sync.Mutex{},
		runningScans:      make(map[types.FilePath]*scans.ScanProgress),
		supportedFiles:    make(map[string]bool),
		packageIssueCache: make(map[string][]types.Issue),
	}

	// Test case 1: Command contains --all-projects, should remove it initially
	t.Run("removes --all-projects from command", func(t *testing.T) {
		// Setup command with --all-projects
		initialArgs := []string{"--all-projects"}
		parameterBlacklist := map[string]bool{}
		path := types.FilePath("/path/to/project")
		folderConfig := &types.FolderConfig{FolderPath: path}

		// Call the method under test
		result, _ := cliScanner.prepareScanCommand(initialArgs, parameterBlacklist, path, folderConfig)

		// Verify that --all-projects was initially removed (it may be added back later in the method)
		// Count occurrences of --all-projects in the command
		allProjectsCount := 0
		for _, arg := range result {
			if arg == "--all-projects" {
				allProjectsCount++
			}
		}

		// Should be added exactly once at the end (after being removed initially)
		assert.Equal(t, 1, allProjectsCount, "--all-projects should be present exactly once in the final command")

		// The last item should be --all-projects (since it's added at the end if allowed)
		assert.Equal(t, "--all-projects", result[len(result)-1], "--all-projects should be the last parameter")
	})

	// Test case 2: Command with both --all-projects and a conflicting parameter
	t.Run("handles conflicting parameters with --all-projects", func(t *testing.T) {
		path := types.FilePath("/path/to/project")
		engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliAdditionalOssParameters), []string{"--file=package.json"})
		defer engine.GetConfiguration().Unset(configresolver.UserGlobalKey(types.SettingCliAdditionalOssParameters))

		initialArgs := []string{"--all-projects"}
		parameterBlacklist := map[string]bool{}
		// Use nil folderConfig so config resolution uses global (UserGlobalKey)
		result, _ := cliScanner.prepareScanCommand(initialArgs, parameterBlacklist, path, nil)

		containsAllProjects := false
		for _, arg := range result {
			if arg == "--all-projects" {
				containsAllProjects = true
				break
			}
		}
		assert.False(t, containsAllProjects, "--all-projects should not be present when there are conflicting parameters")
		assert.Contains(t, result, "--file=package.json", "The conflicting parameter should be present")
	})

	// Test case 3: Any parameter on allProjectsParamBlacklist should prevent auto-appending --all-projects.
	t.Run("does not append --all-projects when a blacklisted parameter is present", func(t *testing.T) {
		testCases := []struct {
			name            string
			parameter       string
			expectedInCmd   string
			expectedMessage string
		}{
			{
				name:            "--file",
				parameter:       "--file=package.json",
				expectedInCmd:   "--file=package.json",
				expectedMessage: "--all-projects should not be present when --file is present",
			},
			{
				name:            "--package-manager",
				parameter:       "--package-manager=npm",
				expectedInCmd:   "--package-manager=npm",
				expectedMessage: "--all-projects should not be present when --package-manager is present",
			},
			{
				name:            "--project-name",
				parameter:       "--project-name=my-project",
				expectedInCmd:   "--project-name=my-project",
				expectedMessage: "--all-projects should not be present when --project-name is present",
			},
			{
				name:            "--yarn-workspaces",
				parameter:       "--yarn-workspaces",
				expectedInCmd:   "--yarn-workspaces",
				expectedMessage: "--all-projects should not be present when --yarn-workspaces is present",
			},
			{
				name:            "--docker",
				parameter:       "--docker",
				expectedInCmd:   "--docker",
				expectedMessage: "--all-projects should not be present when --docker is present",
			},
			{
				name:            "--all-sub-projects",
				parameter:       "--all-sub-projects",
				expectedInCmd:   "--all-sub-projects",
				expectedMessage: "--all-projects should not be present when --all-sub-projects is present",
			},
			{
				name:            "--maven-aggregate-project",
				parameter:       "--maven-aggregate-project",
				expectedInCmd:   "--maven-aggregate-project",
				expectedMessage: "--all-projects should not be present when --maven-aggregate-project is also present",
			},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliAdditionalOssParameters), []string{tc.parameter})
				defer engine.GetConfiguration().Unset(configresolver.UserGlobalKey(types.SettingCliAdditionalOssParameters))

				initialArgs := []string{}
				parameterBlacklist := map[string]bool{}
				path := types.FilePath("/path/to/project")
				// Use nil folderConfig so config resolution uses global (UserGlobalKey)
				result, _ := cliScanner.prepareScanCommand(initialArgs, parameterBlacklist, path, nil)

				assert.NotContains(t, result, "--all-projects", tc.expectedMessage)
				assert.Contains(t, result, tc.expectedInCmd, "Blacklisted parameter should be present")
			})
		}
	})
}

func TestConvertScanResultToIssues_IgnoredIssuesNotPropagated(t *testing.T) {
	engine := testutil.UnitTest(t)

	// Create a mock scan result with both ignored and non-ignored issues
	scanResult := &scanResult{
		ProjectName: "test-project",
		Vulnerabilities: []ossIssue{
			{
				Id:          "SNYK-1",
				Name:        "Regular Issue",
				Title:       "Regular Vulnerability",
				PackageName: "package1",
				Version:     "1.0.0",
				IsIgnored:   false,
			},
			{
				Id:          "SNYK-2",
				Name:        "Ignored Issue",
				Title:       "Ignored Vulnerability",
				PackageName: "package2",
				Version:     "2.0.0",
				IsIgnored:   true,
				Ignores: []ProjectIgnore{
					{
						Reason: "Test reason for ignoring",
					},
				},
			},
		},
	}

	// Mock dependencies
	workDir := types.FilePath("/test/workdir")
	targetFilePath := types.FilePath("/test/workdir/package.json")
	fileContent := []byte("test file content")

	// Create mock learn service and error reporter
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	learnService := mock_learn.NewMockService(ctrl)
	errorReporter := error_reporting.NewTestErrorReporter(engine)

	// Expect GetLesson to be called for the non-ignored issue (SNYK-1) when there's no AST node
	learnService.EXPECT().
		GetLesson("", "SNYK-1", nil, nil, types.DependencyVulnerability).
		Return(&learn.Lesson{Url: "https://learn.snyk.io/lesson/test"}, nil).
		AnyTimes()

	// Empty package issue cache
	packageIssueCache := make(map[string][]types.Issue)

	configResolver := testutil.DefaultConfigResolver(engine)
	// Convert scan results to issues
	issues := convertScanResultToIssues(engine, configResolver, scanResult, workDir, targetFilePath, fileContent, learnService, errorReporter, packageIssueCache, engine.GetConfiguration().GetString(configresolver.UserGlobalKey(types.SettingFormat)), nil)

	// Verify that only non-ignored issues are included in the result
	assert.Equal(t, 1, len(issues), "Expected only one non-ignored issue")

	// Get the issue and verify it's the non-ignored one
	issue, ok := issues[0].(*snyk.Issue)
	require.True(t, ok, "Expected issue to be of type *snyk.Issue")
	assert.Equal(t, "SNYK-1", issue.ID, "Expected the non-ignored issue ID")

	// Also verify the package issue cache only contains the non-ignored issue
	packageKey := "package1@1.0.0"
	cachedIssues, exists := packageIssueCache[packageKey]
	assert.True(t, exists, "Expected the package issue cache to contain the non-ignored issue")
	assert.Equal(t, 1, len(cachedIssues), "Expected one issue in the package issue cache")

	// Verify that the ignored issue's package key doesn't exist in the cache
	ignoredPackageKey := "package2@2.0.0"
	_, ignoredExists := packageIssueCache[ignoredPackageKey]
	assert.False(t, ignoredExists, "Expected the ignored issue to not be in the package issue cache")
}

func Test_isForceLegacyCLI(t *testing.T) {
	t.Run("returns true when env var is set", func(t *testing.T) {
		t.Setenv("SNYK_FORCE_LEGACY_CLI", "1")
		assert.True(t, isForceLegacyCLI())
	})
	t.Run("returns false when env var is not set", func(t *testing.T) {
		assert.False(t, isForceLegacyCLI())
	})
}

func Test_findLegacyOnlyFlag(t *testing.T) {
	tests := []struct {
		name     string
		cmd      []string
		expected string
	}{
		{"--unmanaged flag", []string{"snyk", "test", "--json", "--unmanaged", "/tmp"}, "--unmanaged"},
		{"--print-graph flag", []string{"snyk", "test", "--print-graph"}, "--print-graph"},
		{"--print-deps flag", []string{"snyk", "test", "--print-deps"}, "--print-deps"},
		{"--print-dep-paths flag", []string{"snyk", "test", "--print-dep-paths"}, "--print-dep-paths"},
		{"no legacy flags", []string{"snyk", "test", "--json", "/tmp"}, ""},
		{"empty cmd", []string{}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, findLegacyOnlyFlag(tc.cmd))
		})
	}
}

func Test_findNewFeature(t *testing.T) {
	logger := zerolog.Nop()
	t.Run("returns FF name when risk score FF is set", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{featureflag.UseExperimentalRiskScoreInCLI: true})
		assert.Equal(t, featureflag.UseExperimentalRiskScoreInCLI, findNewFeature(&logger, fc, []string{"snyk", "test"}))
	})
	t.Run("returns FF name when ostest FF is set", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{featureflag.UseOsTest: true})
		assert.Equal(t, featureflag.UseOsTest, findNewFeature(&logger, fc, []string{"snyk", "test"}))
	})
	t.Run("returns flag when --reachability in cmd", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{})
		assert.Equal(t, "--reachability", findNewFeature(&logger, fc, []string{"snyk", "test", "--reachability"}))
	})
	t.Run("returns flag when --sbom in cmd", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{})
		assert.Equal(t, "--sbom", findNewFeature(&logger, fc, []string{"snyk", "test", "--sbom"}))
	})
	t.Run("returns empty when no new features", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{})
		assert.Empty(t, findNewFeature(&logger, fc, []string{"snyk", "test"}))
	})
}

func Test_shouldUseLegacyScan(t *testing.T) {
	logger := zerolog.Nop()
	t.Run("legacy when SNYK_FORCE_LEGACY_CLI set", func(t *testing.T) {
		t.Setenv("SNYK_FORCE_LEGACY_CLI", "1")
		fc := folderConfigWithFlags(map[string]bool{featureflag.UseOsTest: true})
		useLegacy, reason := shouldUseLegacyScan(&logger, fc, []string{"snyk", "test"})
		assert.True(t, useLegacy)
		assert.Contains(t, reason, "SNYK_FORCE_LEGACY_CLI")
	})
	t.Run("legacy when --unmanaged flag", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{featureflag.UseOsTest: true})
		useLegacy, reason := shouldUseLegacyScan(&logger, fc, []string{"snyk", "test", "--unmanaged"})
		assert.True(t, useLegacy)
		assert.Contains(t, reason, "--unmanaged")
	})
	t.Run("legacy when no new features required", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{})
		useLegacy, reason := shouldUseLegacyScan(&logger, fc, []string{"snyk", "test"})
		assert.True(t, useLegacy)
		assert.Contains(t, reason, "no new features")
	})
	t.Run("new flow when feature flags present", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{featureflag.UseOsTest: true})
		dir := t.TempDir()
		useLegacy, reason := shouldUseLegacyScan(&logger, fc, []string{"snyk", "test", dir})
		assert.False(t, useLegacy)
		assert.Contains(t, reason, "ostest")
		assert.Contains(t, reason, featureflag.UseOsTest)
	})
	t.Run("force legacy overrides feature flags", func(t *testing.T) {
		t.Setenv("SNYK_FORCE_LEGACY_CLI", "true")
		fc := folderConfigWithFlags(map[string]bool{featureflag.UseOsTest: true, featureflag.UseExperimentalRiskScoreInCLI: true})
		useLegacy, _ := shouldUseLegacyScan(&logger, fc, []string{"snyk", "test"})
		assert.True(t, useLegacy)
	})
	t.Run("legacy-only flag overrides feature flags", func(t *testing.T) {
		fc := folderConfigWithFlags(map[string]bool{featureflag.UseOsTest: true})
		useLegacy, _ := shouldUseLegacyScan(&logger, fc, []string{"snyk", "test", "--print-graph"})
		assert.True(t, useLegacy)
	})
}

func Test_shouldUseLegacyScan_uv(t *testing.T) {
	logger := zerolog.Nop()
	const newFlow = "new ostest workflow (matched: enableUvCLI)"
	const noUvLock = "no new features required (enableUvCLI on, but no uv.lock)"
	tests := []struct {
		name           string
		enableUvCLI    bool
		files          []string
		args           []string
		forceLegacy    bool
		expectLegacy   bool
		expectedReason string
	}{
		{name: "root uv.lock with --all-projects", enableUvCLI: true, files: []string{"uv.lock"}, args: []string{"--all-projects"}, expectedReason: newFlow},
		{name: "nested uv.lock with --all-projects", enableUvCLI: true, files: []string{"svc/api/uv.lock"}, args: []string{"--all-projects"}, expectedReason: newFlow},
		{name: "uv.lock only under node_modules", enableUvCLI: true, files: []string{"node_modules/pkg/uv.lock"}, args: []string{"--all-projects"}, expectLegacy: true, expectedReason: noUvLock},
		{name: "no uv.lock", enableUvCLI: true, files: []string{"pyproject.toml"}, args: []string{"--all-projects"}, expectLegacy: true, expectedReason: noUvLock},
		{name: "flag off with uv.lock", enableUvCLI: false, files: []string{"uv.lock"}, args: []string{"--all-projects"}, expectLegacy: true, expectedReason: "no new features required"},
		{name: "--file non-uv manifest, root has no uv.lock", enableUvCLI: true, files: []string{"sub/uv.lock", "requirements.txt"}, args: []string{"--file=requirements.txt"}, expectLegacy: true, expectedReason: noUvLock},
		{name: "--file=<path> pointing at uv.lock", enableUvCLI: true, files: []string{"sub/uv.lock"}, args: []string{"--file=sub/uv.lock"}, expectedReason: newFlow},
		{name: "--file <path> pointing at uv.lock", enableUvCLI: true, files: []string{"sub/uv.lock"}, args: []string{"--file", "sub/uv.lock"}, expectedReason: newFlow},
		{name: "--file as last arg without value falls back to root", enableUvCLI: true, files: []string{"uv.lock"}, args: []string{"--file"}, expectedReason: newFlow},
		{name: "--file after unknown flags with values", enableUvCLI: true, files: []string{"sub/uv.lock"}, args: []string{"--org", "my-org", "--severity-threshold=high", "--file", "sub/uv.lock"}, expectedReason: newFlow},
		{name: "--file after -- belongs to the build tool", enableUvCLI: true, files: []string{"sub/uv.lock"}, args: []string{"--", "--file=sub/uv.lock"}, expectLegacy: true, expectedReason: noUvLock},
		{name: "last --file wins", enableUvCLI: true, files: []string{"sub/uv.lock", "requirements.txt"}, args: []string{"--file", "requirements.txt", "--file=sub/uv.lock"}, expectedReason: newFlow},
		{name: "SNYK_FORCE_LEGACY_CLI wins over uv", enableUvCLI: true, files: []string{"uv.lock"}, args: []string{"--all-projects"}, forceLegacy: true, expectLegacy: true, expectedReason: "SNYK_FORCE_LEGACY_CLI env var set"},
		{name: "legacy-only flag wins over uv", enableUvCLI: true, files: []string{"uv.lock"}, args: []string{"--all-projects", "--print-graph"}, expectLegacy: true, expectedReason: "legacy-only flag: --print-graph"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.forceLegacy {
				t.Setenv("SNYK_FORCE_LEGACY_CLI", "1")
			}
			dir := t.TempDir()
			for _, f := range tc.files {
				p := filepath.Join(dir, f)
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
				require.NoError(t, os.WriteFile(p, []byte{}, 0o600))
			}
			fc := folderConfigWithFlags(nil)
			fc.FolderPath = types.FilePath(dir)
			fc.SetFeatureFlag(featureflag.EnableUvCLI, tc.enableUvCLI)

			useLegacy, reason := shouldUseLegacyScan(&logger, fc, append([]string{"snyk", "test", "--json"}, tc.args...))

			assert.Equal(t, tc.expectLegacy, useLegacy)
			assert.Equal(t, tc.expectedReason, reason)
		})
	}
}

func Test_shouldUseLegacyScan_referenceScanInheritsEnableUvCLI(t *testing.T) {
	logger := zerolog.Nop()
	workspace := folderConfigWithFlags(nil)
	workspace.FolderPath = types.FilePath(t.TempDir())
	workspace.SetFeatureFlag(featureflag.EnableUvCLI, true)
	referenceDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(referenceDir, "uv.lock"), []byte{}, 0o600))
	reference := &types.FolderConfig{FolderPath: types.FilePath(referenceDir), ConfigResolver: workspace.ConfigResolver}

	types.CopyFolderConfigValues(workspace.Conf(), workspace.FolderPath, reference.FolderPath)
	useLegacy, reason := shouldUseLegacyScan(&logger, reference, []string{"snyk", "test", "--json"})

	assert.False(t, useLegacy)
	assert.Equal(t, "new ostest workflow (matched: enableUvCLI)", reason)
}

// Test_NewCLIScanner_ProgressChannelIsolation verifies that the tracker created
// during scanInternal writes to the channel passed to NewCLIScanner() and to no
// other scanner's channel (IDE-2036).
func Test_NewCLIScanner_ProgressChannelIsolation(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	learnMock := mock_learn.NewMockService(ctrl)
	learnMock.EXPECT().GetAllLessons().Return([]learn.Lesson{{}}, nil).AnyTimes()
	learnMock.EXPECT().GetLesson(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&learn.Lesson{}, nil).AnyTimes()

	newScanner := func(progressCh chan types.ProgressParams) types.ProductScanner {
		return NewCLIScanner(engine, performance.NewInstrumentor(), error_reporting.NewTestErrorReporter(engine),
			cli.NewTestExecutor(engine), learnMock, notification.NewMockNotifier(),
			defaultResolver(t, engine), progress.NewTrackerWithChannel(progressCh, engine.GetLogger()))
	}

	// Both scanners and both channels exist before any scan runs, so an empty
	// siblingCh afterwards is an observation rather than a tautology.
	scannerCh := make(chan types.ProgressParams, 100)
	siblingCh := make(chan types.ProgressParams, 100)
	scanner := newScanner(scannerCh)
	_ = newScanner(siblingCh)

	ctx := ctx2.NewContextWithFolderConfig(t.Context(), folderConfigWithFlags(nil))

	// package.json is a supported manifest, so the scan reaches scanInternal and
	// fires the progress tracker. The scan itself may fail (fake CLI) — irrelevant.
	_, _ = scanner.Scan(ctx, "package.json")

	assert.NotEmpty(t, scannerCh,
		"progress events must be routed to the channel passed to NewCLIScanner()")
	assert.Empty(t, siblingCh,
		"another scanner's channel must not receive events from this scanner")
}

func TestCLIScanner_updateArgs_folderAdditionalEnv(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	cliScanner := &CLIScanner{
		engine:            engine,
		cli:               cli.NewTestExecutorWithResponse(engine, "{}"),
		instrumentor:      performance.NewInstrumentor(),
		errorReporter:     error_reporting.NewTestErrorReporter(engine),
		notifier:          notifier,
		configResolver:    defaultResolver(t, engine),
		mutex:             &sync.RWMutex{},
		inlineValueMutex:  &sync.RWMutex{},
		packageScanMutex:  &sync.Mutex{},
		runningScans:      make(map[types.FilePath]*scans.ScanProgress),
		supportedFiles:    make(map[string]bool),
		packageIssueCache: make(map[string][]types.Issue),
	}

	folderPath := types.FilePath("/test")

	setFolderEnv := func(fc *types.FolderConfig, val string) {
		key := configresolver.UserFolderKey(string(types.PathKey(folderPath)), types.SettingAdditionalEnvironment)
		engine.GetConfiguration().Set(key, &configresolver.LocalConfigField{Value: val, Changed: true})
	}

	newFC := func() *types.FolderConfig {
		return &types.FolderConfig{FolderPath: folderPath, ConfigResolver: defaultResolver(t, engine)}
	}

	t.Run("folder env keys added to env map", func(t *testing.T) {
		fc := newFC()
		setFolderEnv(fc, "MY_VAR=hello;ANOTHER=world")

		_, env := cliScanner.updateArgs(folderPath, nil, fc)

		assert.Equal(t, "hello", env["MY_VAR"])
		assert.Equal(t, "world", env["ANOTHER"])
	})

	t.Run("existing env keys not removed when folder env set", func(t *testing.T) {
		fc := newFC()
		setFolderEnv(fc, "NEW_VAR=new")

		_, env := cliScanner.updateArgs(folderPath, nil, fc)

		assert.NotEmpty(t, env["PATH"])
		assert.Equal(t, "new", env["NEW_VAR"])
	})

	t.Run("folder env overrides global env for same key", func(t *testing.T) {
		t.Setenv("CONFLICT_KEY", "global_value")
		fc := newFC()
		setFolderEnv(fc, "CONFLICT_KEY=folder_value")

		_, env := cliScanner.updateArgs(folderPath, nil, fc)

		assert.Equal(t, "folder_value", env["CONFLICT_KEY"])
	})

	t.Run("no folder env is a no-op", func(t *testing.T) {
		fc := newFC()

		_, env := cliScanner.updateArgs(folderPath, nil, fc)

		assert.NotEmpty(t, env["PATH"])
	})

	t.Run("malformed entry without equals sign is skipped", func(t *testing.T) {
		fc := newFC()
		setFolderEnv(fc, "GOOD=val;BADENTRY;ALSO_GOOD=ok")

		_, env := cliScanner.updateArgs(folderPath, nil, fc)

		assert.Equal(t, "val", env["GOOD"])
		assert.Equal(t, "ok", env["ALSO_GOOD"])
		assert.Empty(t, env["BADENTRY"])
	})

	t.Run("value containing equals sign preserved", func(t *testing.T) {
		fc := newFC()
		setFolderEnv(fc, "MY_KEY=val=with=equals")

		_, env := cliScanner.updateArgs(folderPath, nil, fc)

		assert.Equal(t, "val=with=equals", env["MY_KEY"])
	})
}
