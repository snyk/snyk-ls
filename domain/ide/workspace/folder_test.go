/*
 * © 2022 Snyk Limited All rights reserved.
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

package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/puzpuzpuz/xsync/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"

	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	notification2 "github.com/snyk/snyk-ls/application/server/notification"
	"github.com/snyk/snyk-ls/domain/ide/hover"
	"github.com/snyk/snyk-ls/domain/scanstates"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/domain/snyk/persistence"
	"github.com/snyk/snyk-ls/domain/snyk/persistence/mock_persistence"
	"github.com/snyk/snyk-ls/domain/snyk/scanner"
	"github.com/snyk/snyk-ls/infrastructure/featureflag"
	"github.com/snyk/snyk-ls/infrastructure/utils"
	context2 "github.com/snyk/snyk-ls/internal/context"
	"github.com/snyk/snyk-ls/internal/notification"
	"github.com/snyk/snyk-ls/internal/observability/performance"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/storage"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
	"github.com/snyk/snyk-ls/internal/util"
)

func Test_Scan_WhenNoIssues_shouldNotProcessResults(t *testing.T) {
	hoverRecorder := hover.NewFakeHoverService()
	engine := testutil.UnitTest(t)
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("dummy"), "dummy", scanner.NewTestScanner(), hoverRecorder, scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	data := types.ScanData{
		Product:           "",
		Issues:            []types.Issue{},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)

	assert.Equal(t, 0, hoverRecorder.Calls())
}

func Test_ProcessResults_nonFailingScanError_sendsScanErrorNotSuccess(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	f, scanNotifier := NewMockFolderWithScanNotifier(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	f.ProcessResults(t.Context(), types.ScanData{
		Product: product.ProductCode,
		Err:     errors.New(utils.ErrSnykCodeNotEnabledForFolder),
	})

	assert.Len(t, scanNotifier.ErrorCalls(), 1, "SendError should run so IDE receives treeNodeSuffix metadata")
	assert.Empty(t, scanNotifier.SuccessCalls(), "SendSuccess must not run for non-failing scan errors")
	assert.Equal(t, 0, notifier.SendErrorDiagnosticCount(), "non-failing errors must not publish error diagnostics")
}

func Test_ProcessResults_whenDifferentPaths_AddsToCache(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	path1 := types.FilePath(filepath.Join(string(f.path), "path1"))
	path2 := types.FilePath(filepath.Join(string(f.path), "path2"))
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			testutil.NewMockIssue("id1", path1),
			testutil.NewMockIssue("id2", path2),
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ScanFolder(t.Context())
	f.ProcessResults(t.Context(), data)

	assert.Equal(t, 2, f.documentDiagnosticCache.Size())
	assert.NotNil(t, GetValueFromMap(f.documentDiagnosticCache, path1))
	assert.NotNil(t, GetValueFromMap(f.documentDiagnosticCache, path2))
	assert.Len(t, GetValueFromMap(f.documentDiagnosticCache, path1), 1)
	assert.Len(t, GetValueFromMap(f.documentDiagnosticCache, path2), 1)
}

func Test_ProcessResults_whenSamePaths_AddsToCache(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	filePath := types.FilePath("dummy/path1")
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			testutil.NewMockIssue("id1", filePath),
			testutil.NewMockIssue("id2", filePath),
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)

	assert.Equal(t, 1, len(f.Issues()))
	assert.Len(t, f.IssuesForFile(filePath), 2)
}

func Test_ProcessResults_whenDifferentPaths_AccumulatesIssues(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	path1 := types.FilePath(filepath.Join(string(f.path), "path1"))
	path2 := types.FilePath(filepath.Join(string(f.path), "path2"))
	path3 := types.FilePath(filepath.Join(string(f.path), "path3"))
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			testutil.NewMockIssue("id1", path1),
			testutil.NewMockIssue("id2", path2),
			testutil.NewMockIssue("id3", path3),
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)

	assert.Len(t, f.Issues(), 3)
	assert.Len(t, f.IssuesForFile(path1), 1)
	assert.Len(t, f.IssuesForFile(path2), 1)
	assert.Len(t, f.IssuesForFile(path3), 1)
}

func Test_ProcessResults_whenSamePaths_AccumulatesIssues(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	path1 := types.FilePath(filepath.Join(string(f.path), "path1"))
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			testutil.NewMockIssue("id1", path1),
			testutil.NewMockIssue("id2", path1),
			testutil.NewMockIssue("id3", path1),
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)

	assert.Len(t, f.Issues(), 1)
	issuesForFile := f.IssuesForFile(path1)
	assert.NotNil(t, issuesForFile)
	assert.Len(t, issuesForFile, 3)
}

func Test_ProcessResults_whenSamePathsAndDuplicateIssues_DeDuplicates(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	path1 := types.FilePath(filepath.Join(string(f.path), "path1"))
	path2 := types.FilePath(filepath.Join(string(f.path), "path2"))
	issue1 := testutil.NewMockIssue("id1", path1)
	issue2 := testutil.NewMockIssue("id2", path1)
	issue3 := testutil.NewMockIssue("id3", path1)
	issue4 := testutil.NewMockIssue("id1", path2)
	issue5 := testutil.NewMockIssue("id3", path2)

	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			issue1,
			issue1,
			issue2,
			issue3,
			issue4,
			issue5,
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)

	assert.Len(t, f.Issues(), 2)
	issuesForFile := f.IssuesForFile(path1)
	assert.NotNil(t, issuesForFile)
	assert.Len(t, issuesForFile, 3)
}

func TestProcessResults_whenFilteringSeverity_ProcessesOnlyFilteredIssues(t *testing.T) {
	engine := testutil.UnitTest(t)

	severityFilter := types.NewSeverityFilter(true, false, true, false)
	config.SetSeverityFilterOnConfig(engine.GetConfiguration(), &severityFilter, engine.GetLogger())

	notifier := notification.NewNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	path1 := types.FilePath(filepath.Join(string(f.path), "path1"))
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			testutil.NewMockIssueWithSeverity("id1", types.FilePath(filepath.Join(string(f.path), string(path1))), types.Critical),
			testutil.NewMockIssueWithSeverity("id2", types.FilePath(filepath.Join(string(f.path), string(path1))), types.High),
			testutil.NewMockIssueWithSeverity("id3", types.FilePath(filepath.Join(string(f.path), string(path1))), types.Medium),
			testutil.NewMockIssueWithSeverity("id4", types.FilePath(filepath.Join(string(f.path), string(path1))), types.Low),
			testutil.NewMockIssueWithSeverity("id5", types.FilePath(filepath.Join(string(f.path), string(path1))), types.Critical),
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)

	mtx := &sync.Mutex{}
	var diagnostics []types.Diagnostic

	f.notifier.CreateListener(func(event any) {
		switch params := event.(type) {
		case types.PublishDiagnosticsParams:
			mtx.Lock()
			defer mtx.Unlock()
			diagnostics = params.Diagnostics
		}
	})

	assert.Eventually(
		t,
		func() bool {
			mtx.Lock()
			defer mtx.Unlock()

			hasCorrectIssues := len(diagnostics) == 3 && diagnostics[0].Code == "id1" && diagnostics[1].Code == "id3" && diagnostics[2].Code == "id5"
			return hasCorrectIssues
		},
		1*time.Second,
		10*time.Millisecond,
		"Expected to receive only critical issues",
	)
}

func TestProcessResults_whenFilteringIssueViewOptions_ProcessesOnlyFilteredIssues(t *testing.T) {
	engine := testutil.UnitTest(t)
	resolver := defaultResolver(engine)

	issueViewOptions := types.NewIssueViewOptions(false, true)
	config.SetIssueViewOptionsOnConfig(engine.GetConfiguration(), &issueViewOptions, engine.GetLogger())

	folderPath := types.FilePath("dummy")
	folderConfig := &types.FolderConfig{
		FolderPath:     folderPath,
		ConfigResolver: resolver,
	}
	folderConfig.SetFeatureFlag(featureflag.SnykCodeConsistentIgnores, true)

	notifier := notification.NewNotifier()
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "dummy", scanner.NewTestScanner(), hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notifier, persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), resolver, engine)

	path1 := types.FilePath(filepath.Join(string(f.path), "path1"))
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			testutil.NewMockIssueWithIgnored("id1", types.FilePath(filepath.Join(string(f.path), string(path1))), true),
			testutil.NewMockIssueWithIgnored("id2", types.FilePath(filepath.Join(string(f.path), string(path1))), false),
			testutil.NewMockIssueWithIgnored("id3", types.FilePath(filepath.Join(string(f.path), string(path1))), true),
			testutil.NewMockIssueWithIgnored("id4", types.FilePath(filepath.Join(string(f.path), string(path1))), false),
			testutil.NewMockIssueWithIgnored("id5", types.FilePath(filepath.Join(string(f.path), string(path1))), true),
		},
		UpdateGlobalCache: true,
		SendAnalytics:     false,
	}

	f.ProcessResults(t.Context(), data)

	mtx := &sync.Mutex{}
	var diagnostics []types.Diagnostic

	f.notifier.CreateListener(func(event any) {
		switch params := event.(type) {
		case types.PublishDiagnosticsParams:
			mtx.Lock()
			defer mtx.Unlock()
			diagnostics = params.Diagnostics
		}
	})

	assert.Eventually(
		t,
		func() bool {
			mtx.Lock()
			defer mtx.Unlock()

			hasCorrectIssues := len(diagnostics) == 3 && diagnostics[0].Code == "id1" && diagnostics[1].Code == "id3" && diagnostics[2].Code == "id5"
			return hasCorrectIssues
		},
		1*time.Second,
		10*time.Millisecond,
		"Expected to receive only ignored issues",
	)
}

func Test_Clear(t *testing.T) {
	engine := testutil.UnitTest(t)
	notifier := notification.NewNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	path1 := types.FilePath(filepath.Join(string(f.path), "path1"))
	path2 := types.FilePath(filepath.Join(string(f.path), "path2"))
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			testutil.NewMockIssue("id1", path1),
			testutil.NewMockIssue("id2", path2),
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)

	f.Clear()

	assert.Equal(t, 0, f.documentDiagnosticCache.Size())
	assert.True(t, f.hoverService.(*hover.FakeHoverService).DeletedHovers[path1])
	assert.True(t, f.hoverService.(*hover.FakeHoverService).DeletedHovers[path2])

	_, path1Pending := f.pendingEmptyDiagnostics.Load(path1)
	_, path2Pending := f.pendingEmptyDiagnostics.Load(path2)
	assert.True(t, path1Pending, "path1 should be marked for empty diagnostic")
	assert.True(t, path2Pending, "path2 should be marked for empty diagnostic")

	mtx := &sync.Mutex{}
	clearDiagnosticNotifications := 0
	f.notifier.DisposeListener()
	f.notifier.CreateListener(func(event any) {
		switch params := event.(type) {
		case types.PublishDiagnosticsParams:
			if len(params.Diagnostics) == 0 {
				mtx.Lock()
				clearDiagnosticNotifications++
				mtx.Unlock()
			}
		}
	})

	f.postScanAction()

	assert.Eventually(
		t,
		func() bool {
			mtx.Lock()
			defer mtx.Unlock()
			return clearDiagnosticNotifications == 2
		},
		1*time.Second,
		10*time.Millisecond,
	)
	f.notifier.DisposeListener()
}

func Test_IsTrusted_shouldReturnFalseByDefault(t *testing.T) {
	engine := testutil.UnitTest(t)
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	f := NewMockFolder(engine, notification.NewMockNotifier())
	assert.False(t, f.IsTrusted())
}

func Test_IsTrusted_shouldReturnTrueForPathContainedInTrustedFolders(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{"dummy"})
	f := NewMockFolder(engine, notification.NewMockNotifier())
	assert.True(t, f.IsTrusted())
}

func Test_IsTrusted_shouldReturnTrueForSubfolderOfTrustedFolders_Linux(t *testing.T) {
	engine := testutil.IntegTest(t)
	testsupport.NotOnWindows(t, "Unix/macOS file paths are incompatible with Windows")
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{"/dummy"})
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("/dummy/dummyF"), "dummy", scanner.NewTestScanner(), hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	assert.True(t, f.IsTrusted())
}

func Test_IsTrusted_shouldReturnFalseForDifferentFolder(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{"/dummy"})
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("/UntrustedPath"), "dummy", scanner.NewTestScanner(), hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	assert.False(t, f.IsTrusted())
}

func Test_IsTrusted_shouldReturnTrueForSubfolderOfTrustedFolders(t *testing.T) {
	engine := testutil.IntegTest(t)
	testsupport.OnlyOnWindows(t, "Windows specific test")
	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustEnabled), true)
	conf.Set(configresolver.UserGlobalKey(types.SettingTrustedFolders), []types.FilePath{"c:\\dummy"})
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("c:\\dummy\\dummyF"), "dummy", scanner.NewTestScanner(), hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	assert.True(t, f.IsTrusted())
}

func Test_IsTrusted_shouldReturnTrueIfTrustFeatureDisabled(t *testing.T) {
	engine := testutil.UnitTest(t) // disables trust feature
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("c:\\dummy\\dummyF"), "dummy", scanner.NewTestScanner(), hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	assert.True(t, f.IsTrusted())
}

func Test_FilterCachedDiagnostics_filtersDisabledSeverity(t *testing.T) {
	engine := testutil.UnitTest(t)

	// arrange
	filePath, folderPath := types.FilePath("test/path"), types.FilePath("test")

	criticalIssue := &snyk.Issue{
		AffectedFilePath: filePath,
		Severity:         types.Critical,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}
	highIssue := &snyk.Issue{
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}
	mediumIssue := &snyk.Issue{
		AffectedFilePath: filePath,
		Severity:         types.Medium,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}
	lowIssue := &snyk.Issue{
		AffectedFilePath: filePath,
		Severity:         types.Low,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}

	scannerRecorder := scanner.NewTestScanner()
	scannerRecorder.Issues = []types.Issue{
		criticalIssue,
		highIssue,
		mediumIssue,
		lowIssue,
	}

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "Test", scannerRecorder, hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	ctx := t.Context()

	config.SetSeverityFilterOnConfig(engine.GetConfiguration(), util.Ptr(types.NewSeverityFilter(true, true, false, false)), engine.GetLogger())

	// act
	f.ScanFile(ctx, filePath)
	filteredDiagnostics := f.filterDiagnostics(f.Issues())

	// assert
	assert.Len(t, filteredDiagnostics[filePath], 2)
	assert.Contains(t, filteredDiagnostics[filePath], criticalIssue)
	assert.Contains(t, filteredDiagnostics[filePath], highIssue)
}

func Test_FilterCachedDiagnostics_filtersIgnoredIssues(t *testing.T) {
	engine := testutil.UnitTest(t)
	resolver := defaultResolver(engine)

	// arrange
	filePath, folderPath := types.FilePath("test/path"), types.FilePath("test")

	folderConfig := &types.FolderConfig{
		FolderPath:     folderPath,
		ConfigResolver: resolver,
	}
	folderConfig.SetFeatureFlag(featureflag.SnykCodeConsistentIgnores, true)

	openIssue1 := &snyk.Issue{
		AffectedFilePath: filePath,
		IsIgnored:        false,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}
	openIssue2 := &snyk.Issue{
		AffectedFilePath: filePath,
		IsIgnored:        false,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}
	ignoredIssue1 := &snyk.Issue{
		AffectedFilePath: filePath,
		IsIgnored:        true,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}
	ignoredIssue2 := &snyk.Issue{
		AffectedFilePath: filePath,
		IsIgnored:        true,
		Product:          product.ProductOpenSource,
		AdditionalData:   snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()},
	}

	scannerRecorder := scanner.NewTestScanner()
	scannerRecorder.SendAnalytics = false
	scannerRecorder.Issues = []types.Issue{
		openIssue1,
		openIssue2,
		ignoredIssue1,
		ignoredIssue2,
	}

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "Test", scannerRecorder, hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	ctx := t.Context()

	config.SetIssueViewOptionsOnConfig(engine.GetConfiguration(), util.Ptr(types.NewIssueViewOptions(true, false)), engine.GetLogger())

	// act
	f.ScanFile(ctx, filePath)
	filteredDiagnostics := f.filterDiagnostics(f.Issues())

	// assert
	assert.Len(t, filteredDiagnostics[filePath], 2)
	assert.Contains(t, filteredDiagnostics[filePath], openIssue1)
	assert.Contains(t, filteredDiagnostics[filePath], openIssue2)
}

func Test_FilterIssues_RiskScoreThreshold(t *testing.T) {
	// Shared setup for all subtests
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())

	// Create minimal folder for testing FilterIssues
	sc := scanner.NewTestScanner()
	folder := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test-folder", sc, hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	// Create issues with different risk scores
	issue1 := &snyk.Issue{
		ID:               "issue-1",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductOpenSource,
		AdditionalData: snyk.OssIssueData{
			Key:       "issue-1-key",
			RiskScore: 300,
		},
	}

	issue2 := &snyk.Issue{
		ID:               "issue-2",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductOpenSource,
		AdditionalData: snyk.OssIssueData{
			Key:       "issue-2-key",
			RiskScore: 500,
		},
	}

	issue3 := &snyk.Issue{
		ID:               "issue-3",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductOpenSource,
		AdditionalData: snyk.OssIssueData{
			Key:       "issue-3-key",
			RiskScore: 600,
		},
	}

	supportedIssueTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}

	issuesByFile := snyk.IssuesByFile{
		filePath: {issue1, issue2, issue3},
	}

	t.Run("shows all issues when threshold is zero", func(t *testing.T) {
		// Set folder config with feature flag enabled
		resolver := defaultResolver(engine)
		folderConfig := &types.FolderConfig{
			FolderPath:     folderPath,
			ConfigResolver: resolver,
		}
		folderConfig.SetFeatureFlag(featureflag.UseExperimentalRiskScoreInCLI, true) // The one we actually use.

		// Set global risk score threshold to 0 (show all)
		engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingRiskScoreThreshold), 0)

		// Verify all issues are visible when threshold is 0
		filteredIssues := folder.FilterIssues(issuesByFile, supportedIssueTypes)
		require.Contains(t, filteredIssues, filePath)
		assert.ElementsMatch(t, filteredIssues[filePath], []types.Issue{issue1, issue2, issue3}, "All issues should be visible when threshold is 0")
	})

	t.Run("filters issues by threshold", func(t *testing.T) {
		// Set folder config with feature flag enabled
		resolver := defaultResolver(engine)
		folderConfig := &types.FolderConfig{
			FolderPath:     folderPath,
			ConfigResolver: resolver,
		}
		folderConfig.SetFeatureFlag(featureflag.UseExperimentalRiskScoreInCLI, true) // The one we actually use.

		// Set global risk score threshold of 400
		engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingRiskScoreThreshold), 400)

		// Verify filtering works correctly with threshold of 400
		filteredIssues := folder.FilterIssues(issuesByFile, supportedIssueTypes)
		require.Contains(t, filteredIssues, filePath)

		assert.Len(t, filteredIssues[filePath], 2, "Only issues with risk score >= 400 should be visible")
		assert.NotContains(t, filteredIssues[filePath], issue1, "Issue 1 (risk score 300) should be filtered out")
		assert.Contains(t, filteredIssues[filePath], issue2, "Issue 2 (risk score 500) should be visible")
		assert.Contains(t, filteredIssues[filePath], issue3, "Issue 3 (risk score 600) should be visible")
	})
}

func Test_FilterIssues_CombinedFiltering(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())

	// Set up folder config with feature flags enabled
	resolver := defaultResolver(engine)
	folderConfig := &types.FolderConfig{
		FolderPath:     folderPath,
		ConfigResolver: resolver,
	}
	folderConfig.SetFeatureFlag(featureflag.UseExperimentalRiskScoreInCLI, true) // The one we actually use.
	folderConfig.SetFeatureFlag(featureflag.SnykCodeConsistentIgnores, true)

	// Set global risk score threshold
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingRiskScoreThreshold), 400)
	// Disable low severity in global config
	severityFilter := types.NewSeverityFilter(true, true, true, false)
	config.SetSeverityFilterOnConfig(engine.GetConfiguration(), &severityFilter, engine.GetLogger())
	// Only show open issues (not ignored)
	config.SetIssueViewOptionsOnConfig(engine.GetConfiguration(), util.Ptr(types.NewIssueViewOptions(true, false)), engine.GetLogger())

	sc := scanner.NewTestScanner()
	folder := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test-folder", sc, hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	// Issue that passes all filters (visible)
	visibleIssue := &snyk.Issue{
		ID:               "visible",
		AffectedFilePath: filePath,
		Severity:         types.High,
		IsIgnored:        false,
		Product:          product.ProductOpenSource,
		AdditionalData: snyk.OssIssueData{
			Key:       "visible-key",
			RiskScore: 500,
		},
	}

	// Issue filtered by unsupported type (IaC not in supportedIssueTypes)
	unsupportedTypeIssue := &snyk.Issue{
		ID:               "unsupported-type",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductInfrastructureAsCode,
	}

	// Issue filtered by severity (Low severity disabled)
	lowSeverityIssue := &snyk.Issue{
		ID:               "low-severity",
		AffectedFilePath: filePath,
		Severity:         types.Low,
		Product:          product.ProductOpenSource,
		AdditionalData: snyk.OssIssueData{
			Key:       "low-severity-key",
			RiskScore: 500,
		},
	}

	// Issue filtered by risk score (below threshold of 400)
	lowRiskScoreIssue := &snyk.Issue{
		ID:               "low-risk-score",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductOpenSource,
		AdditionalData: snyk.OssIssueData{
			Key:       "low-risk-key",
			RiskScore: 300,
		},
	}

	// Issue filtered by issue view options (ignored issue when only showing open)
	ignoredIssue := &snyk.Issue{
		ID:               "ignored",
		AffectedFilePath: filePath,
		Severity:         types.High,
		IsIgnored:        true,
		Product:          product.ProductOpenSource,
		AdditionalData: snyk.OssIssueData{
			Key:       "ignored-key",
			RiskScore: 500,
		},
	}

	supportedIssueTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
		// IaC intentionally not included to test unsupported type filtering
	}

	issuesByFile := snyk.IssuesByFile{
		filePath: {visibleIssue, unsupportedTypeIssue, lowSeverityIssue, lowRiskScoreIssue, ignoredIssue},
	}

	// Test FilterIssues returns only the visible issue
	// All other issues should be filtered for their respective reasons
	filteredIssues := folder.FilterIssues(issuesByFile, supportedIssueTypes)
	require.Contains(t, filteredIssues, filePath)

	// Only the visible issue should pass all filters
	assert.Len(t, filteredIssues[filePath], 1, "Only one issue should be visible (4 filtered: unsupported type, severity, risk score, issue view options)")
	assert.Contains(t, filteredIssues[filePath], visibleIssue, "Issue passing all filters should be visible")
	assert.NotContains(t, filteredIssues[filePath], unsupportedTypeIssue, "IaC issue should be filtered (unsupported type)")
	assert.NotContains(t, filteredIssues[filePath], lowSeverityIssue, "Low severity issue should be filtered (severity filter)")
	assert.NotContains(t, filteredIssues[filePath], lowRiskScoreIssue, "Low risk score issue should be filtered (risk score threshold)")
	assert.NotContains(t, filteredIssues[filePath], ignoredIssue, "Ignored issue should be filtered (issue view options)")
}

// Test_FilterIssues_DeltaDisabled_KeepsNonNewIssue verifies a non-new issue still reaches
// diagnostics when delta filtering is disabled.
func Test_FilterIssues_DeltaDisabled_KeepsNonNewIssue(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())
	resolver := defaultResolver(engine)
	folderConfig := &types.FolderConfig{
		FolderPath:     folderPath,
		ConfigResolver: resolver,
	}

	sc := scanner.NewTestScanner()
	folder := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test-folder", sc, hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(), persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), resolver, engine)

	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))
	notNewIssue := &snyk.Issue{
		ID:               "not-new",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductOpenSource,
		IsNew:            false,
	}
	issuesByFile := snyk.IssuesByFile{filePath: {notNewIssue}}
	supportedIssueTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}

	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingScanNetNew), false)

	filtered := folder.filterIssuesWithConfig(issuesByFile, supportedIssueTypes, folderConfig)

	assert.Contains(t, filtered[filePath], notNewIssue, "the issue must pass through when delta filtering is disabled")
}

func Test_filterByIsNew(t *testing.T) {
	engine := testutil.UnitTest(t)
	f := NewMockFolder(engine, notification.NewMockNotifier())

	filePath := types.FilePath("/test/test.go")

	newIssue := &snyk.Issue{ID: "new", IsNew: true, Product: product.ProductCode}
	oldIssue := &snyk.Issue{ID: "old", IsNew: false, Product: product.ProductCode}
	f.baselineAvailable.Store(product.ProductCode, true)

	t.Run("returns only new issues and counts the rest as dropped", func(t *testing.T) {
		filtered, dropped := f.filterByIsNew(snyk.IssuesByFile{filePath: {newIssue, oldIssue}})

		assert.Equal(t, []types.Issue{newIssue}, filtered[filePath])
		assert.Equal(t, 1, dropped)
	})

	t.Run("nil issues are skipped without being counted as dropped", func(t *testing.T) {
		filtered, dropped := f.filterByIsNew(snyk.IssuesByFile{filePath: {newIssue, nil, oldIssue}})

		assert.Equal(t, []types.Issue{newIssue}, filtered[filePath])
		assert.Equal(t, 1, dropped, "a nil entry must not be counted as a not-net-new drop")
	})
}

func Test_ClearDiagnosticsByIssueType(t *testing.T) {
	// Arrange
	engine := testutil.UnitTest(t)
	notifier := notification.NewMockNotifier()
	f := NewMockFolder(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)
	filePath := types.FilePath(filepath.Join(string(f.path), "path1"))
	mockOpenSourceIssue := testutil.NewMockIssue("id1", filePath)
	removedIssueType := product.FilterableIssueTypeOpenSource
	mockOpenSourceIssue.Product = product.ProductOpenSource
	mockIacIssue := testutil.NewMockIssue("id2", filePath)
	mockIacIssue.Product = product.ProductInfrastructureAsCode
	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			mockIacIssue,
			mockOpenSourceIssue,
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	f.ProcessResults(t.Context(), data)
	const expectedIssuesCountAfterRemoval = 1

	// Act
	f.ClearDiagnosticsByIssueType(removedIssueType)

	// Assert
	issues := f.IssuesForFile(filePath)
	t.Run("Does not return diagnostics of that type", func(t *testing.T) {
		for _, issue := range issues {
			assert.NotEqual(t, removedIssueType, issue.GetProduct())
		}
	})

	t.Run("Return diagnostics of other types", func(t *testing.T) {
		assert.Len(t, issues, expectedIssuesCountAfterRemoval)
	})
}

func Test_processResults_ShouldSendSuccess(t *testing.T) {
	// Arrange
	engine := testutil.UnitTest(t)

	notifier := notification.NewMockNotifier()
	f, scanNotifier := NewMockFolderWithScanNotifier(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)
	var path = "path1"
	mockCodeIssue := testutil.NewMockIssue("id1", types.FilePath(filepath.Join(string(f.path), path)))

	data := types.ScanData{
		Product:           product.ProductOpenSource,
		Issues:            []types.Issue{mockCodeIssue},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}
	// Act
	f.ProcessResults(t.Context(), data)

	// Assert
	assert.Len(t, scanNotifier.SuccessCalls(), 1)
}

func Test_processResults_ShouldSendError(t *testing.T) {
	// Arrange
	engine := testutil.UnitTest(t)

	notifier := notification.NewMockNotifier()
	f, scanNotifier := NewMockFolderWithScanNotifier(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)
	const filePath = "path1"
	mockCodeIssue := testutil.NewMockIssue("id1", filePath)

	data := types.ScanData{
		Product: product.ProductOpenSource,
		Issues: []types.Issue{
			mockCodeIssue,
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
		Err:               errors.New("test error"),
	} // Act
	f.ProcessResults(t.Context(), data)

	// Assert
	assert.Empty(t, scanNotifier.SuccessCalls())
	assert.Len(t, scanNotifier.ErrorCalls(), 1)
}

func Test_processResults_NonFailingError_sendsScanErrorWithoutDiagnostics(t *testing.T) {
	// Arrange
	engine := testutil.UnitTest(t)

	notifier := notification.NewMockNotifier()
	f, scanNotifier := NewMockFolderWithScanNotifier(engine, notifier)
	setupWorkspaceWithFolder(engine, f, notifier)

	data := types.ScanData{
		Product:           product.ProductOpenSource,
		UpdateGlobalCache: true,
		SendAnalytics:     true,
		Err:               errors.New(utils.MsgNotAuthenticatedNoScan),
	}

	// Act
	f.ProcessResults(t.Context(), data)

	// Assert: IDE still gets $/snyk/scan error + presentableError (e.g. treeNodeSuffix); no success, no editor diagnostics
	assert.Empty(t, scanNotifier.SuccessCalls())
	assert.Len(t, scanNotifier.ErrorCalls(), 1)
	assert.Equal(t, 0, notifier.SendErrorDiagnosticCount())
}

func Test_ProcessResults_MissingDeltaReference_SendsQuietScanErrorWithoutDiagnostic(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		message string
		suffix  string
	}{
		{"no base branch", scanner.ErrMissingDeltaReference, "No base branch, showing all issues. Pick one in the issues list.", "(no reference branch)"},
		{"base branch not found", scanner.ErrBaseBranchNotFound, "Base branch not found, showing all issues. Pick another in the issues list.", "(base branch not found)"},
		{"not a git repository", scanner.ErrNotGitRepo, "Not a git repository, showing all issues. Set a reference folder in the issues list.", "(not a git repository)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := testutil.UnitTest(t)
			conf := engine.GetConfiguration()
			types.SetGlobalUser(conf, types.SettingScanNetNew, true)
			notifier := notification.NewMockNotifier()
			scanNotifier, err := notification2.NewScanNotifier(notifier, defaultResolver(engine))
			require.NoError(t, err)

			folderPath := types.FilePath(t.TempDir())
			agg := scanstates.NewScanStateAggregator(conf, engine.GetLogger(), &scanstates.NoopEmitter{}, defaultResolver(engine), engine)
			agg.Init([]types.FilePath{folderPath})
			agg.SetScanDone(folderPath, product.ProductCode, true, tt.err)

			f := NewFolder(conf, engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(), hover.NewFakeHoverService(),
				scanNotifier, notifier, persistence.NewNopScanPersister(), agg, featureflag.NewFakeService(), defaultResolver(engine), engine)
			setupWorkspaceWithFolder(engine, f, notifier)

			f.ProcessResults(t.Context(), types.ScanData{Product: product.ProductCode, IsReferenceScan: true})

			var scanParams []types.SnykScanParams
			for _, msg := range notifier.SentMessages() {
				if p, ok := msg.(types.SnykScanParams); ok {
					scanParams = append(scanParams, p)
				}
			}
			require.Len(t, scanParams, 1)
			assert.Equal(t, types.ErrorStatus, scanParams[0].Status)
			require.NotNil(t, scanParams[0].PresentableError)
			assert.Equal(t, tt.message, scanParams[0].PresentableError.ErrorMessage)
			assert.False(t, scanParams[0].PresentableError.ShowNotification)
			assert.Equal(t, tt.suffix, scanParams[0].PresentableError.TreeNodeSuffix)
			assert.Equal(t, 0, notifier.SendErrorDiagnosticCount(), "a missing delta reference is not a failed scan")
		})
	}
}

func Test_processResults_ShouldSendAnalyticsToAPI(t *testing.T) {
	engine := testutil.UnitTest(t)

	engineMock, engineConfig := testutil.SetUpEngineMock(t, engine)

	engineMock.EXPECT().GetWorkflows().AnyTimes()

	notifier := notification.NewNotifier()
	f, _ := NewMockFolderWithScanNotifier(engineMock, notifier)
	setupWorkspaceWithFolder(engineMock, f, notifier)

	const testFolderOrg = "test-org"
	types.SetPreferredOrgAndOrgSetByUser(engineConfig, f.path, testFolderOrg, true)

	filePath := types.FilePath(filepath.Join(string(f.path), "path1"))
	mockCodeIssue := testutil.NewMockIssue("id1", filePath)

	data := types.ScanData{
		Product:           product.ProductOpenSource,
		Issues:            []types.Issue{mockCodeIssue},
		Path:              f.path,
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}

	ic := analytics.NewInstrumentationCollector()

	ua := util.GetUserAgent(engineConfig, config.Version)
	ic.SetUserAgent(ua)
	categories := setupCategories(&data, testutil.DefaultConfigResolver(engineMock), engineMock, nil)
	ic.SetCategory(categories)
	ic.SetStage("dev")
	ic.SetStatus("Success") //or get result status from scan
	ic.SetInteractionType("Scan done")
	summary := createTestSummary(&data, engineConfig, engineMock.GetLogger())
	ic.SetTestSummary(summary)
	ic.SetType("Analytics")

	capturedCh := testutil.MockAndCaptureWorkflowInvocation(t, engineMock, localworkflows.WORKFLOWID_REPORT_ANALYTICS, 1)

	// Act
	f.ProcessResults(t.Context(), data)

	// Wait for async analytics sending
	captured := testsupport.RequireEventuallyReceive(t, capturedCh, time.Second, 10*time.Millisecond, "analytics should have been sent")

	// Assert: Verify analytics payload
	actualV2InstrumentationObject, err := analytics.GetV2InstrumentationObject(ic)
	require.NoError(t, err)
	assert.Equal(t, "snyk-ls", actualV2InstrumentationObject.Data.Attributes.Runtime.Application.Name)
	assert.Equal(t, "dev", string(*actualV2InstrumentationObject.Data.Attributes.Interaction.Stage))
	assert.Equal(t, "Success", actualV2InstrumentationObject.Data.Attributes.Interaction.Status)
	assert.Equal(t, "Scan done", actualV2InstrumentationObject.Data.Attributes.Interaction.Type)
	assert.Equal(t, []string{data.Product.ToProductCodename(), "test"}, *actualV2InstrumentationObject.Data.Attributes.Interaction.Categories)
	assert.Equal(t, "Analytics", actualV2InstrumentationObject.Data.Type)
	assert.Empty(t, actualV2InstrumentationObject.Data.Attributes.Interaction.Errors)
	assert.Equal(t, []map[string]any{{"name": "medium", "count": 1}}, *actualV2InstrumentationObject.Data.Attributes.Interaction.Results)

	// Assert: Verify analytics sent with correct folder org
	actualOrg := captured.Config.Get(configuration.ORGANIZATION)
	assert.Equal(t, testFolderOrg, actualOrg, "analytics should use folder-specific org")
}

func Test_processResults_ShouldReportScanSourceAndDeltaScanType(t *testing.T) {
	engine := testutil.UnitTest(t)

	engineMock, engineConfig := testutil.SetUpEngineMock(t, engine)

	notifier := notification.NewNotifier()
	f, _ := NewMockFolderWithScanNotifier(engineMock, notifier)
	setupWorkspaceWithFolder(engineMock, f, notifier)

	const testFolderOrg = "test-org"
	types.SetPreferredOrgAndOrgSetByUser(engineConfig, f.path, testFolderOrg, true)

	scanData := types.ScanData{
		Product:           product.ProductOpenSource,
		Path:              f.path,
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}

	engineMock.EXPECT().GetWorkflows().AnyTimes()

	// Capture analytics WF's data and config (using channel for safe goroutine communication)
	capturedCh := testutil.MockAndCaptureWorkflowInvocation(t, engineMock, localworkflows.WORKFLOWID_REPORT_ANALYTICS, 1)

	ctx := context2.NewContextWithScanSource(context2.NewContextWithDeltaScanType(t.Context(), context2.WorkingDirectory), context2.LLM)

	// Act
	f.ProcessResults(ctx, scanData)

	// Wait for async analytics sending
	captured := testsupport.RequireEventuallyReceive(t, capturedCh, time.Second, 10*time.Millisecond, "analytics should have been sent")

	// Assert: Verify payload contains scan_source and scan_type
	require.Len(t, captured.Input, 1)
	payload := string(captured.Input[0].GetPayload().([]byte))
	require.NotEmpty(t, payload)
	assert.Contains(t, payload, "scan_source")
	assert.Contains(t, payload, "scan_type")

	// Assert: Verify analytics sent with correct folder org
	actualOrg := captured.Config.Get(configuration.ORGANIZATION)
	assert.Equal(t, testFolderOrg, actualOrg, "analytics should use folder-specific org")
}

func Test_processResults_ShouldCountSeverityByProduct(t *testing.T) {
	engine := testutil.UnitTest(t)

	notifier := notification.NewNotifier()
	engineMock, engineConfig := testutil.SetUpEngineMock(t, engine)

	f, _ := NewMockFolderWithScanNotifier(engineMock, notifier)

	// Setup workspace with folder for analytics
	setupWorkspaceWithFolder(engineMock, f, notifier)

	// Configure folder-specific org
	const testFolderOrg = "test-folder-org-uuid"
	types.SetPreferredOrgAndOrgSetByUser(engineConfig, f.Path(), testFolderOrg, true)

	filePath := types.FilePath(filepath.Join(string(f.Path()), "dummy.java"))
	scanData := types.ScanData{
		Product: product.ProductOpenSource,
		Path:    f.Path(),
		Issues: []types.Issue{
			&snyk.Issue{Severity: types.Critical, Product: product.ProductOpenSource, AffectedFilePath: filePath, AdditionalData: snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()}},
			&snyk.Issue{Severity: types.Critical, Product: product.ProductOpenSource, AffectedFilePath: filePath, AdditionalData: snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()}},
			&snyk.Issue{Severity: types.Critical, IsIgnored: true, Product: product.ProductOpenSource, AffectedFilePath: filePath, AdditionalData: snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()}},
			&snyk.Issue{Severity: types.High, Product: product.ProductOpenSource, AffectedFilePath: filePath, AdditionalData: snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()}},
			&snyk.Issue{Severity: types.High, Product: product.ProductOpenSource, AffectedFilePath: filePath, AdditionalData: snyk.OssIssueData{Key: util.Result(uuid.NewUUID()).String()}},
		},
		UpdateGlobalCache: true,
		SendAnalytics:     true,
	}

	engineMock.EXPECT().GetWorkflows().AnyTimes()

	// Capture analytics WF's data and config to verify folder org
	capturedCh := testutil.MockAndCaptureWorkflowInvocation(t, engineMock, localworkflows.WORKFLOWID_REPORT_ANALYTICS, 1)

	// Act
	f.ProcessResults(t.Context(), scanData)

	// Assert: Verify severity counts
	require.NotEmpty(t, scanData.GetSeverityIssueCounts())
	require.Equal(t, product.ProductOpenSource, scanData.Product)
	require.Equal(t, 3, scanData.GetSeverityIssueCounts()[types.Critical].Total)
	require.Equal(t, 2, scanData.GetSeverityIssueCounts()[types.Critical].Open)
	require.Equal(t, 1, scanData.GetSeverityIssueCounts()[types.Critical].Ignored)

	// Wait for async analytics sending and verify org
	captured := testsupport.RequireEventuallyReceive(t, capturedCh, time.Second, 10*time.Millisecond, "analytics should have been sent")
	actualOrg := captured.Config.Get(configuration.ORGANIZATION)
	assert.Equal(t, testFolderOrg, actualOrg, "analytics should use folder-specific org")
}

func Test_NewFolder_NormalizesPath(t *testing.T) {
	tests := []struct {
		name        string
		inputPath   types.FilePath
		expected    types.FilePath
		windowsOnly bool
	}{
		{
			name:      "removes trailing slash",
			inputPath: "/some/path/to/folder/",
			expected:  "/some/path/to/folder",
		},
		{
			name:        "removes trailing backslash (Windows)",
			inputPath:   `C:\Users\test\folder\`,
			expected:    `C:\Users\test\folder`,
			windowsOnly: true,
		},
		{
			name:      "cleans double separators",
			inputPath: "/some//path/to///folder",
			expected:  "/some/path/to/folder",
		},
		{
			name:      "consistent with PathKey",
			inputPath: "/some/path/to/folder/",
			expected:  types.PathKey("/some/path/to/folder/"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.windowsOnly {
				testsupport.OnlyOnWindows(t, "Windows-specific path normalization test")
			} else {
				testsupport.NotOnWindows(t, "Unix-specific path normalization test")
			}
			engine := testutil.UnitTest(t)

			f := NewFolder(
				engine.GetConfiguration(),
				engine.GetLogger(),
				tt.inputPath,
				"test",
				scanner.NewTestScanner(),
				hover.NewFakeHoverService(),
				scanner.NewMockScanNotifier(),
				notification.NewMockNotifier(),
				persistence.NewNopScanPersister(),
				scanstates.NewNoopStateAggregator(),
				featureflag.NewFakeService(),
				defaultResolver(engine),
				engine,
			)

			assert.Equal(t, tt.expected, f.Path())
		})
	}
}

func Test_GetDelta_BaselineMissingVsSnapshotCorrupted(t *testing.T) {
	tests := []struct {
		name                string
		persistedListErr    error
		expectedReturnedErr error
	}{
		{
			name:                "baseline missing returns error",
			persistedListErr:    persistence.ErrBaselineDoesntExist,
			expectedReturnedErr: persistence.ErrBaselineDoesntExist,
		},
		{
			name:                "snapshot corrupted returns error",
			persistedListErr:    persistence.ErrSnapshotCorrupted,
			expectedReturnedErr: persistence.ErrSnapshotCorrupted,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := testutil.UnitTest(t)
			ctrl := gomock.NewController(t)

			folderPath := types.FilePath(t.TempDir())
			filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

			mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
			mockPersister.EXPECT().
				GetPersistedIssueList(gomock.Any(), product.ProductCode).
				Return(nil, tt.persistedListErr).
				Times(1)

			sc := scanner.NewTestScanner()
			sc.Issues = []types.Issue{
				&snyk.Issue{
					ID:               "issue-1",
					AffectedFilePath: filePath,
					Severity:         types.High,
					Product:          product.ProductCode,
					AdditionalData:   snyk.CodeIssueData{Key: "key-1"},
				},
			}

			f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", sc,
				hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
				notification.NewMockNotifier(), mockPersister,
				scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

			f.documentDiagnosticCache.Store(filePath, sc.Issues)

			conf := engine.GetConfiguration()
			conf.Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)

			// enrichCachedIssuesWithDelta should return the persister error
			err := f.enrichCachedIssuesWithDelta(product.ProductCode)
			assert.ErrorIs(t, err, tt.expectedReturnedErr)

			// GetDelta fails open: with no baseline available, all issues are returned
			// rather than hidden behind an IsNew flag that was never computed.
			result := f.GetDelta(product.ProductCode)
			require.Len(t, result[filePath], 1)
			assert.Equal(t, "issue-1", result[filePath][0].GetID())
		})
	}
}

func Test_GetDelta_ReturnsOnlyNewIssues(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	newIssue := &snyk.Issue{
		ID:               "new-issue",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-new"},
	}
	newIssue.SetIsNew(true)

	oldIssue := &snyk.Issue{
		ID:               "old-issue",
		AffectedFilePath: filePath,
		Severity:         types.Medium,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-old"},
	}
	oldIssue.SetIsNew(false)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), persistence.NewNopScanPersister(),
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	f.documentDiagnosticCache.Store(filePath, []types.Issue{newIssue, oldIssue})
	f.baselineAvailable.Store(product.ProductCode, true)

	result := f.GetDelta(product.ProductCode)

	require.Len(t, result[filePath], 1)
	assert.Equal(t, "new-issue", result[filePath][0].GetID())
}

func Test_FilterIssues_NoBaseline_ReturnsAllIssues(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductCode).
		Return(nil, persistence.ErrBaselineDoesntExist).
		Times(1)

	issueA := &snyk.Issue{ID: "issue-a", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductCode, AdditionalData: snyk.CodeIssueData{Key: "key-a"}}
	issueB := &snyk.Issue{ID: "issue-b", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductCode, AdditionalData: snyk.CodeIssueData{Key: "key-b"}}

	notifier := notification.NewMockNotifier()
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notifier, mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	setupWorkspaceWithFolder(engine, f, notifier)

	require.ErrorIs(t, f.enrichCachedIssuesWithDelta(product.ProductCode), persistence.ErrBaselineDoesntExist)

	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)

	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true}
	issues := snyk.IssuesByFile{filePath: {issueA, issueB}}
	filtered := f.filterIssuesWithConfig(issues, supportedTypes, f.FolderConfigReadOnly())

	require.Len(t, filtered[filePath], 2, "no baseline means every finding should be shown, not just IsNew ones")
}

func Test_FilterIssues_CorruptedSnapshot_ReturnsAllIssues(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductCode).
		Return(nil, persistence.ErrSnapshotCorrupted).
		Times(1)

	issueA := &snyk.Issue{ID: "issue-a", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductCode, AdditionalData: snyk.CodeIssueData{Key: "key-a"}}

	notifier := notification.NewMockNotifier()
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notifier, mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	setupWorkspaceWithFolder(engine, f, notifier)

	require.ErrorIs(t, f.enrichCachedIssuesWithDelta(product.ProductCode), persistence.ErrSnapshotCorrupted)

	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)

	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true}
	issues := snyk.IssuesByFile{filePath: {issueA}}
	filtered := f.filterIssuesWithConfig(issues, supportedTypes, f.FolderConfigReadOnly())

	require.Len(t, filtered[filePath], 1, "a corrupted snapshot must fail open, not hide every finding")
}

func Test_FilterIssues_MixedProducts_FailsOpenPerProduct(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	codeIssue := &snyk.Issue{ID: "code-issue", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductCode, AdditionalData: snyk.CodeIssueData{Key: "code-key"}}
	ossExisting := &snyk.Issue{ID: "oss-existing", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductOpenSource, AdditionalData: snyk.CodeIssueData{Key: "oss-key-existing"}}
	ossNew := &snyk.Issue{ID: "oss-new", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductOpenSource, AdditionalData: snyk.CodeIssueData{Key: "oss-key-new"}}
	ossBaseline := &snyk.Issue{ID: "oss-existing", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductOpenSource, AdditionalData: snyk.CodeIssueData{Key: "oss-key-existing"}}

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductCode).
		Return(nil, persistence.ErrBaselineDoesntExist).
		Times(1)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductOpenSource).
		Return([]types.Issue{ossBaseline}, nil).
		Times(1)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	f.documentDiagnosticCache.Store(filePath, []types.Issue{codeIssue, ossExisting, ossNew})

	require.ErrorIs(t, f.enrichCachedIssuesWithDelta(product.ProductCode), persistence.ErrBaselineDoesntExist)
	require.NoError(t, f.enrichCachedIssuesWithDelta(product.ProductOpenSource))

	codeDelta := f.GetDelta(product.ProductCode)
	require.Len(t, codeDelta[filePath], 1, "a product without a baseline fails open and keeps its issue")
	assert.Equal(t, "code-issue", codeDelta[filePath][0].GetID())

	ossDelta := f.GetDelta(product.ProductOpenSource)
	require.Len(t, ossDelta[filePath], 1, "a product with a baseline only keeps the newly introduced issue")
	assert.Equal(t, "oss-new", ossDelta[filePath][0].GetID())
}

func Test_FilterIssues_BaselineLost_RevertsToFailOpen(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	oldIssue := &snyk.Issue{ID: "old-issue", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductCode, AdditionalData: snyk.CodeIssueData{Key: "key-old"}}
	baselineIssue := &snyk.Issue{ID: "old-issue", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductCode, AdditionalData: snyk.CodeIssueData{Key: "key-old"}}

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	gomock.InOrder(
		mockPersister.EXPECT().GetPersistedIssueList(gomock.Any(), product.ProductCode).Return([]types.Issue{baselineIssue}, nil),
		mockPersister.EXPECT().GetPersistedIssueList(gomock.Any(), product.ProductCode).Return(nil, persistence.ErrSnapshotCorrupted),
	)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	f.documentDiagnosticCache.Store(filePath, []types.Issue{oldIssue})

	require.NoError(t, f.enrichCachedIssuesWithDelta(product.ProductCode))
	assert.True(t, f.IsBaselineAvailable(product.ProductCode))
	require.Empty(t, f.GetDelta(product.ProductCode)[filePath], "a known issue is filtered out while the baseline is available")

	require.ErrorIs(t, f.enrichCachedIssuesWithDelta(product.ProductCode), persistence.ErrSnapshotCorrupted)
	assert.False(t, f.IsBaselineAvailable(product.ProductCode))
	require.Len(t, f.GetDelta(product.ProductCode)[filePath], 1, "losing the baseline reverts to fail-open")
}

func Test_enrichCachedIssuesWithDelta_NoCurrentIssues_StillRecordsBaselineAvailability(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	folderPath := types.FilePath(t.TempDir())

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductCode).
		Return([]types.Issue{}, nil).
		Times(1)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	_, cached := f.baselineAvailable.Load(product.ProductCode)
	require.False(t, cached, "no baseline availability should be cached before any scan runs")

	err := f.enrichCachedIssuesWithDelta(product.ProductCode)

	require.NoError(t, err)
	assert.True(t, f.IsBaselineAvailable(product.ProductCode), "GetPersistedIssueList must run and record baseline availability even with no current issues")
}

func Test_filterByIsNew_KeepsIssuesOfProductsWithoutBaseline(t *testing.T) {
	engine := testutil.UnitTest(t)
	f := NewMockFolder(engine, notification.NewMockNotifier())

	filePath := types.FilePath("dummy/test.go")
	noBaselineIssue := &snyk.Issue{ID: "no-baseline-issue", AffectedFilePath: filePath, Severity: types.High, Product: product.ProductCode, AdditionalData: snyk.CodeIssueData{Key: "key-1"}}
	noBaselineIssue.SetIsNew(false)

	f.baselineAvailable.Store(product.ProductCode, false)

	result, _ := f.filterByIsNew(snyk.IssuesByFile{filePath: {noBaselineIssue}})

	require.Len(t, result[filePath], 1, "an issue whose product has no baseline must be kept even when IsNew is false")
}

func Test_IsDeltaAppliedForProduct_FalseWhenDeltaDisabled(t *testing.T) {
	engine := testutil.UnitTest(t)
	f := NewMockFolder(engine, notification.NewMockNotifier())

	f.baselineAvailable.Store(product.ProductCode, true)

	require.False(t, f.IsDeltaFindingsEnabled(), "delta findings should be disabled by default")
	assert.False(t, f.IsDeltaAppliedForProduct(product.ProductCode), "delta cannot be applied when it isn't enabled, even with a baseline available")
}

func Test_IsBaselineAvailable_DefaultsFalse(t *testing.T) {
	engine := testutil.UnitTest(t)
	f := NewMockFolder(engine, notification.NewMockNotifier())

	assert.False(t, f.IsBaselineAvailable(product.ProductCode), "a folder that has never recorded a baseline must fail open")
}

// Test_IsBaselineAvailable_NoCacheEntry_ConsultsPersisterAndFindsBaseline covers
// the restart case: no scan has run yet this session, so baselineAvailable has
// no cache entry, but a baseline actually exists on disk from a previous
// session. IsBaselineAvailable must consult the persister lazily rather than
// reporting the empty-cache zero value.
func Test_IsBaselineAvailable_NoCacheEntry_ConsultsPersisterAndFindsBaseline(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductCode).
		Return([]types.Issue{&snyk.Issue{ID: "baseline-issue"}}, nil).
		Times(1)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.FilePath(t.TempDir()), "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	assert.True(t, f.IsBaselineAvailable(product.ProductCode), "a baseline on disk from a previous session must be found even before any scan runs this session")
}

// Test_IsBaselineAvailable_NoCacheEntry_ConsultsPersisterAndFindsNoBaseline is
// the counterpart: no cache entry and no baseline on disk either.
func Test_IsBaselineAvailable_NoCacheEntry_ConsultsPersisterAndFindsNoBaseline(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductCode).
		Return(nil, persistence.ErrBaselineDoesntExist).
		Times(1)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.FilePath(t.TempDir()), "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	assert.False(t, f.IsBaselineAvailable(product.ProductCode), "no baseline on disk must fail open")
}

// Test_IsBaselineAvailable_CachedEntry_DoesNotHitPersister guards the other
// half of the fix: once a scan this session has already recorded a baseline
// state, IsBaselineAvailable must not re-read from disk.
func Test_IsBaselineAvailable_CachedEntry_DoesNotHitPersister(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(gomock.Any(), product.ProductCode).
		Times(0)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.FilePath(t.TempDir()), "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	f.baselineAvailable.Store(product.ProductCode, true)

	assert.True(t, f.IsBaselineAvailable(product.ProductCode), "a scan-populated cache entry must be returned as-is")
}

func Test_enrichCachedIssuesWithDelta_BaselineMissingVsSnapshotCorrupted(t *testing.T) {
	tests := []struct {
		name             string
		persistedListErr error
	}{
		{
			name:             "baseline missing does not mark issues as new",
			persistedListErr: persistence.ErrBaselineDoesntExist,
		},
		{
			name:             "snapshot corrupted does not mark issues as new",
			persistedListErr: persistence.ErrSnapshotCorrupted,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := testutil.UnitTest(t)
			ctrl := gomock.NewController(t)

			folderPath := types.FilePath(t.TempDir())
			filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

			mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
			mockPersister.EXPECT().
				GetPersistedIssueList(gomock.Any(), product.ProductCode).
				Return(nil, tt.persistedListErr).
				Times(1)

			issue := &snyk.Issue{
				ID:               "issue-1",
				AffectedFilePath: filePath,
				Severity:         types.High,
				Product:          product.ProductCode,
				AdditionalData:   snyk.CodeIssueData{Key: "key-1"},
			}

			f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
				hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
				notification.NewMockNotifier(), mockPersister,
				scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

			f.documentDiagnosticCache.Store(filePath, []types.Issue{issue})

			err := f.enrichCachedIssuesWithDelta(product.ProductCode)

			assert.ErrorIs(t, err, tt.persistedListErr)
			assert.False(t, issue.GetIsNew(), "issue should not be marked as new when baseline is unavailable")
		})
	}
}

func Test_FilterAndPublishDiagnostics_CombinesAllProductDiagnosticsPerFile(t *testing.T) {
	engine := testutil.UnitTest(t)

	// Setup.
	folderPath := types.FilePath("dummy")
	notifier := notification.NewMockNotifier()

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "dummy", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notifier, persistence.NewNopScanPersister(),
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	setupWorkspaceWithFolder(engine, f, notifier)

	filePath := types.FilePath(filepath.Join(string(folderPath), "file1.go"))
	ossIssue := testutil.NewMockIssue("oss-1", filePath)
	iacIssue := testutil.NewMockIssue("iac-1", filePath)
	iacIssue.Product = product.ProductInfrastructureAsCode

	f.documentDiagnosticCache.Store(filePath, []types.Issue{ossIssue, iacIssue})

	// Act.
	f.FilterAndPublishDiagnostics(product.ProductOpenSource)

	// Verify.
	var allDiagParams []types.PublishDiagnosticsParams
	for _, msg := range notifier.SentMessages() {
		if dp, ok := msg.(types.PublishDiagnosticsParams); ok {
			allDiagParams = append(allDiagParams, dp)
		}
	}

	require.Len(t, allDiagParams, 1, "expected exactly one PublishDiagnosticsParams total")
	assert.Equal(t, uri.PathToUri(filePath), allDiagParams[0].URI)
	assert.Len(t, allDiagParams[0].Diagnostics, 2, "should combine diagnostics from both OSS and IaC products")
}

// setupWorkspaceWithFolder creates a workspace and adds the given folder to it
func setupWorkspaceWithFolder(engine workflow.Engine, folder *Folder, notifier notification.Notifier) {
	w := New(engine.GetConfiguration(), engine.GetLogger(), performance.NewInstrumentor(), scanner.NewTestScanner(), hover.NewFakeHoverService(),
		scanner.NewMockScanNotifier(), notifier, persistence.NewNopScanPersister(),
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
	config.SetWorkspace(engine.GetConfiguration(), w)
	w.AddFolder(folder)
}

func NewMockFolder(engine workflow.Engine, notifier notification.Notifier) *Folder {
	return NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("dummy"), "dummy", scanner.NewTestScanner(), hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notifier, persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)
}

func NewMockFolderWithScanNotifier(engine workflow.Engine, notifier notification.Notifier) (*Folder, *scanner.MockScanNotifier) {
	scanNotifier := scanner.NewMockScanNotifier()
	return NewFolder(engine.GetConfiguration(), engine.GetLogger(), types.PathKey("dummy"), "dummy", scanner.NewTestScanner(), hover.NewFakeHoverService(), scanNotifier, notifier, persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine), scanNotifier
}

func defaultResolver(engine workflow.Engine) types.ConfigResolverInterface {
	return testutil.DefaultConfigResolver(engine)
}

func GetValueFromMap(m *xsync.MapOf[types.FilePath, []types.Issue], key types.FilePath) []types.Issue {
	value, _ := m.Load(key)
	return value
}

func Test_markForEmptyDiagnostic_addsPathToPendingSet(t *testing.T) {
	c := testutil.UnitTest(t)
	f := NewMockFolder(c, notification.NewMockNotifier())
	path := types.FilePath("test/file.go")

	f.markForEmptyDiagnostic(path)

	_, exists := f.pendingEmptyDiagnostics.Load(path)
	assert.True(t, exists, "path should be in pending set after marking")
}

func Test_flushPendingEmptyDiagnostics_sendsForPathsWithNoIssues(t *testing.T) {
	c := testutil.UnitTest(t)
	notifier := notification.NewNotifier()
	f := NewMockFolder(c, notifier)
	setupWorkspaceWithFolder(c, f, notifier)
	path := types.FilePath(filepath.Join(string(f.path), "path1"))

	var received []types.PublishDiagnosticsParams
	mtx := &sync.Mutex{}
	f.notifier.CreateListener(func(event any) {
		if params, ok := event.(types.PublishDiagnosticsParams); ok {
			mtx.Lock()
			received = append(received, params)
			mtx.Unlock()
		}
	})

	f.markForEmptyDiagnostic(path)
	f.postScanAction()

	assert.Eventually(t, func() bool {
		mtx.Lock()
		defer mtx.Unlock()
		return len(received) == 1
	}, 1*time.Second, 10*time.Millisecond)

	mtx.Lock()
	assert.Empty(t, received[0].Diagnostics)
	assert.Equal(t, uri.PathToUri(path), received[0].URI)
	mtx.Unlock()
	f.notifier.DisposeListener()
}

func Test_flushPendingEmptyDiagnostics_skipsPathsWithIssues(t *testing.T) {
	c := testutil.UnitTest(t)
	notifier := notification.NewNotifier()
	f := NewMockFolder(c, notifier)
	setupWorkspaceWithFolder(c, f, notifier)
	path := types.FilePath(filepath.Join(string(f.path), "path1"))

	f.ProcessResults(t.Context(), types.ScanData{
		Product:           product.ProductOpenSource,
		Issues:            []types.Issue{testutil.NewMockIssue("id1", path)},
		UpdateGlobalCache: true,
	})

	f.notifier.DisposeListener()
	sentCount := 0
	mtx := &sync.Mutex{}
	f.notifier.CreateListener(func(event any) {
		if params, ok := event.(types.PublishDiagnosticsParams); ok {
			if len(params.Diagnostics) == 0 {
				mtx.Lock()
				sentCount++
				mtx.Unlock()
			}
		}
	})

	f.markForEmptyDiagnostic(path)
	f.postScanAction()

	assert.Never(t, func() bool {
		return sentCount > 0
	}, 5*time.Second, 100*time.Millisecond)

	f.notifier.DisposeListener()
}

func Test_flushPendingEmptyDiagnostics_drainsPendingSet(t *testing.T) {
	c := testutil.UnitTest(t)
	f := NewMockFolder(c, notification.NewNotifier())

	f.markForEmptyDiagnostic("path1")
	f.markForEmptyDiagnostic("path2")

	f.postScanAction()

	assert.Equal(t, 0, f.pendingEmptyDiagnostics.Size())
}

func Test_enrichCachedIssuesWithDelta_StampsIsNewOnCachedIssues(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	currentIssue := &snyk.Issue{
		ID:               "new-issue",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-new"},
	}
	existingIssue := &snyk.Issue{
		ID:               "existing-issue",
		AffectedFilePath: filePath,
		Severity:         types.Medium,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-existing"},
	}

	baselineIssue := &snyk.Issue{
		ID:               "existing-issue",
		AffectedFilePath: filePath,
		Severity:         types.Medium,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-existing"},
	}

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(folderPath, product.ProductCode).
		Return([]types.Issue{baselineIssue}, nil)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	f.documentDiagnosticCache.Store(filePath, []types.Issue{currentIssue, existingIssue})

	err := f.enrichCachedIssuesWithDelta(product.ProductCode)

	require.NoError(t, err)
	assert.True(t, currentIssue.GetIsNew(), "new issue should be marked as IsNew=true")
	assert.False(t, existingIssue.GetIsNew(), "existing issue should be marked as IsNew=false")
}

func Test_enrichCachedIssuesWithDelta_HandlesBaselineMissing(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	issue := &snyk.Issue{
		ID:               "issue-1",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-1"},
	}

	mockPersister := mock_persistence.NewMockScanSnapshotPersister(ctrl)
	mockPersister.EXPECT().
		GetPersistedIssueList(folderPath, product.ProductCode).
		Return(nil, persistence.ErrBaselineDoesntExist)

	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), mockPersister,
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	f.documentDiagnosticCache.Store(filePath, []types.Issue{issue})

	err := f.enrichCachedIssuesWithDelta(product.ProductCode)

	assert.ErrorIs(t, err, persistence.ErrBaselineDoesntExist)
	assert.False(t, issue.GetIsNew(), "issue should not be marked as new when baseline is missing")
}

func Test_filterIssuesWithConfig_UsesCachedIsNew(t *testing.T) {
	engine := testutil.UnitTest(t)

	folderPath := types.FilePath(t.TempDir())
	filePath := types.FilePath(filepath.Join(string(folderPath), "test.go"))

	newIssue := &snyk.Issue{
		ID:               "new-issue",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-new"},
	}
	newIssue.SetIsNew(true)

	oldIssue := &snyk.Issue{
		ID:               "old-issue",
		AffectedFilePath: filePath,
		Severity:         types.High,
		Product:          product.ProductCode,
		AdditionalData:   snyk.CodeIssueData{Key: "key-old"},
	}
	oldIssue.SetIsNew(false)

	notifier := notification.NewMockNotifier()
	f := NewFolder(engine.GetConfiguration(), engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(),
		notification.NewMockNotifier(), persistence.NewNopScanPersister(),
		scanstates.NewNoopStateAggregator(), featureflag.NewFakeService(), defaultResolver(engine), engine)

	setupWorkspaceWithFolder(engine, f, notifier)
	f.baselineAvailable.Store(product.ProductCode, true)

	conf := engine.GetConfiguration()
	conf.Set(configresolver.UserGlobalKey(types.SettingScanNetNew), true)

	issues := snyk.IssuesByFile{
		filePath: {newIssue, oldIssue},
	}

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeCodeSecurity: true,
	}

	filtered := f.filterIssuesWithConfig(issues, supportedTypes, f.FolderConfigReadOnly())

	require.Len(t, filtered[filePath], 1, "should only return new issues when delta is enabled")
	assert.Equal(t, "new-issue", filtered[filePath][0].GetID())
}

// TestFolder_IssueViewOptions covers the three resolution paths for IssueViewOptions():
//   - nil cfg → falls back to global defaults (open=true, ignored=false)
//   - cfg with no folder override → returns global setting (e.g. open=false, ignored=false)
//   - cfg with folder-level override → folder value overrides global (e.g. open=true, ignored=true)
func TestFolder_IssueViewOptions(t *testing.T) {
	t.Run("nil cfg returns global defaults", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		// Leave IVO at default (open=true, ignored=false per DefaultIssueViewOptions).
		f := NewMockFolder(engine, notification.NewMockNotifier())

		got := f.IssueViewOptionsFromConfig(nil)

		// With default GAF config the resolver returns the registered defaults: open=true, ignored=false.
		assert.True(t, got.OpenIssues, "nil cfg: OpenIssues should be true (global default)")
		assert.False(t, got.IgnoredIssues, "nil cfg: IgnoredIssues should be false (global default)")
	})

	t.Run("cfg with no folder override returns global setting", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		conf := engine.GetConfiguration()

		// Override global to both-disabled.
		conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewOpenIssues), false)
		conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewIgnoredIssues), false)

		resolver := defaultResolver(engine)
		folderPath := types.FilePath(t.TempDir())
		folderConfig := &types.FolderConfig{
			FolderPath:     folderPath,
			ConfigResolver: resolver,
		}
		f := NewFolder(conf, engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
			hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(),
			persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(),
			featureflag.NewFakeService(), resolver, engine)

		got := f.IssueViewOptionsFromConfig(folderConfig)

		assert.False(t, got.OpenIssues, "no folder override: OpenIssues should follow global (false)")
		assert.False(t, got.IgnoredIssues, "no folder override: IgnoredIssues should follow global (false)")
	})

	t.Run("cfg with folder-level override takes precedence over global", func(t *testing.T) {
		engine := testutil.UnitTest(t)
		conf := engine.GetConfiguration()

		// Global: both disabled.
		conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewOpenIssues), false)
		conf.Set(configresolver.UserGlobalKey(types.SettingIssueViewIgnoredIssues), false)

		resolver := defaultResolver(engine)
		folderPath := types.FilePath(t.TempDir())

		// Folder-level override: both enabled via UserFolderKey.
		folderKey := string(types.PathKey(folderPath))
		conf.Set(configresolver.UserFolderKey(folderKey, types.SettingIssueViewOpenIssues),
			&configresolver.LocalConfigField{Value: true, Changed: true})
		conf.Set(configresolver.UserFolderKey(folderKey, types.SettingIssueViewIgnoredIssues),
			&configresolver.LocalConfigField{Value: true, Changed: true})

		folderConfig := &types.FolderConfig{
			FolderPath:     folderPath,
			ConfigResolver: resolver,
		}
		f := NewFolder(conf, engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
			hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(),
			persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(),
			featureflag.NewFakeService(), resolver, engine)

		got := f.IssueViewOptionsFromConfig(folderConfig)

		assert.True(t, got.OpenIssues, "folder override: OpenIssues should be true (folder-level wins)")
		assert.True(t, got.IgnoredIssues, "folder override: IgnoredIssues should be true (folder-level wins)")
	})
}

func TestFolder_FilterSeverity_FolderOverrideWinsOverGlobal(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()
	global := types.NewSeverityFilter(true, true, false, false)
	types.SetSeverityFilterOnConfig(conf, &global, engine.GetLogger())
	resolver := defaultResolver(engine)
	folderPath := types.FilePath(t.TempDir())
	types.SetUserFolder(conf, folderPath, types.SettingSeverityFilterMedium, true)
	f := NewFolder(conf, engine.GetLogger(), folderPath, "test", scanner.NewTestScanner(),
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(),
		persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(),
		featureflag.NewFakeService(), resolver, engine)

	assert.Equal(t, types.NewSeverityFilter(true, true, true, false), f.FilterSeverity())
}

func Test_Folder_ScanFolder_CanceledContextSkipsScanAndStorage(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	repoDir := t.TempDir()
	_, err := git.PlainInit(repoDir, false)
	require.NoError(t, err)

	storageFile := filepath.Join(t.TempDir(), "ls-config-test")
	s, err := storage.NewStorageWithCallbacks(storage.WithStorageFile(storageFile))
	require.NoError(t, err)
	conf.SetStorage(s)

	sc := scanner.NewTestScanner()
	f := NewFolder(
		conf, engine.GetLogger(), types.FilePath(repoDir), "test", sc,
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(),
		persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(),
		featureflag.NewFakeService(), defaultResolver(engine), engine,
	)

	require.True(t, f.IsTrusted())

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	f.ScanFolder(canceledCtx)

	assert.False(t, f.IsScanned(), "folder must not be marked scanned when context is canceled")
	assert.Equal(t, 0, sc.Calls(), "scanner must not be called when context is already canceled")
	_, statErr := os.Stat(storageFile)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "storage must not be written when context is already canceled")

	f.ScanFile(canceledCtx, types.FilePath(filepath.Join(repoDir, "file.go")))

	assert.Equal(t, 0, sc.Calls(), "ScanFile must not call scanner when context is already canceled")
	_, statErr = os.Stat(storageFile)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "ScanFile must not write storage when context is already canceled")

	f.ScanFolder(t.Context())

	assert.Equal(t, 1, sc.Calls())
	assert.True(t, f.IsScanned())
	_, err = os.Stat(storageFile)
	assert.NoError(t, err)
}

type midScanCancelScanner struct {
	*scanner.TestScanner
	cancel context.CancelFunc
}

func (s *midScanCancelScanner) Scan(ctx context.Context, path types.FilePath, processResults types.ScanResultProcessor, postAction types.PostAction) {
	s.cancel()
	s.TestScanner.Scan(ctx, path, processResults, postAction)
}

func Test_Folder_ScanFolder_MidScanCancellation_DoesNotMarkScanned(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	ctx, cancel := context.WithCancel(t.Context())
	sc := &midScanCancelScanner{
		TestScanner: scanner.NewTestScanner(),
		cancel:      cancel,
	}
	f := NewFolder(
		conf, engine.GetLogger(), types.FilePath(t.TempDir()), "test", sc,
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(),
		persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(),
		featureflag.NewFakeService(), defaultResolver(engine), engine,
	)

	f.ScanFolder(ctx)

	assert.Equal(t, 1, sc.Calls())
	assert.False(t, f.IsScanned(), "folder must not be marked scanned when context is canceled mid-scan")
}

func Test_Folder_ScanFolderAndScanFile_NilContextDoesNotPanicOrScan(t *testing.T) {
	engine := testutil.UnitTest(t)
	conf := engine.GetConfiguration()

	sc := scanner.NewTestScanner()
	f := NewFolder(
		conf, engine.GetLogger(), types.FilePath(t.TempDir()), "test", sc,
		hover.NewFakeHoverService(), scanner.NewMockScanNotifier(), notification.NewMockNotifier(),
		persistence.NewNopScanPersister(), scanstates.NewNoopStateAggregator(),
		featureflag.NewFakeService(), defaultResolver(engine), engine,
	)

	require.NotPanics(t, func() {
		f.ScanFolder(nil)                                                           //nolint:staticcheck // testing nil context guard
		f.ScanFile(nil, types.FilePath(filepath.Join(string(f.Path()), "file.go"))) //nolint:staticcheck // testing nil context guard
	})

	assert.Equal(t, 0, sc.Calls())
	assert.False(t, f.IsScanned())
}
