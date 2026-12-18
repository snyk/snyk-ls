/*
 * © 2026 Snyk Limited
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
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
)

type pollTriggeredRecorder struct {
	*testsupport.JsonRPCRecorder
	triggerMethod  string
	afterFirstPoll []jrpc2.Request
	once           sync.Once
	polls          atomic.Int64
}

func newPollTriggeredRecorder(base *testsupport.JsonRPCRecorder, triggerMethod string, afterFirstPoll ...jrpc2.Request) *pollTriggeredRecorder {
	return &pollTriggeredRecorder{
		JsonRPCRecorder: base,
		triggerMethod:   triggerMethod,
		afterFirstPoll:  afterFirstPoll,
	}
}

func (r *pollTriggeredRecorder) FindNotificationsByMethod(method string) []jrpc2.Request {
	reqs := r.JsonRPCRecorder.FindNotificationsByMethod(method)
	if method == r.triggerMethod {
		r.polls.Add(1)
		r.once.Do(func() {
			for _, req := range r.afterFirstPoll {
				r.Record(req)
			}
		})
	}
	return reqs
}

func buildNotification(t *testing.T, method string, params any) jrpc2.Request {
	t.Helper()
	rawParams, err := json.Marshal(params)
	require.NoError(t, err)

	req := (&jrpc2.ParsedRequest{
		ID:     "null",
		Method: method,
		Params: rawParams,
	}).ToRequest()
	require.NotNil(t, req)
	require.True(t, req.IsNotification())
	return *req
}

func makeDiagnostic(p product.Product, filePath types.FilePath, id string, isNew bool) types.Diagnostic {
	return types.Diagnostic{
		Source:  string(p),
		Message: "test finding " + id,
		Data: types.ScanIssue{
			Id:       id,
			FilePath: filePath,
			IsNew:    isNew,
		},
	}
}

func makeCodeDiagnostic(filePath types.FilePath, id string, isNew bool) types.Diagnostic {
	return makeDiagnostic(product.ProductCode, filePath, id, isNew)
}

func buildDiagnosticsNotification(t *testing.T, filePath types.FilePath, diags []types.Diagnostic) jrpc2.Request {
	t.Helper()
	return buildNotification(t, "textDocument/publishDiagnostics", types.PublishDiagnosticsParams{
		URI:         uri.PathToUri(filePath),
		Diagnostics: diags,
	})
}

func buildScanNotification(
	t *testing.T,
	p product.Product,
	folderPath types.FilePath,
	status types.ScanStatus,
	errMsg string,
	delta types.DeltaStatus,
) jrpc2.Request {
	t.Helper()
	params := types.SnykScanParams{
		Status:     status,
		Product:    p.ToProductCodename(),
		FolderPath: folderPath,
		Delta:      delta,
	}
	if errMsg != "" {
		params.PresentableError = &types.PresentableError{
			CliError: types.CliError{
				ErrorMessage: errMsg,
			},
		}
	}
	return buildNotification(t, "$/snyk.scan", params)
}

type deltaPass1Fixture struct {
	recorder     *testsupport.JsonRPCRecorder
	folderDir    string
	folderPath   types.FilePath
	baselineFile types.FilePath
	newFile      types.FilePath
}

func setupDeltaPass1(t *testing.T, withNewFile bool) deltaPass1Fixture {
	t.Helper()
	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)
	baselineFile := types.FilePath(filepath.Join(folderDir, "app.js"))
	newFile := types.FilePath(filepath.Join(folderDir, "vulns.js"))

	recorder.Record(buildDiagnosticsNotification(t, baselineFile, []types.Diagnostic{makeCodeDiagnostic(baselineFile, "base-1", false)}))
	if withNewFile {
		recorder.Record(buildDiagnosticsNotification(t, newFile, []types.Diagnostic{makeCodeDiagnostic(newFile, "new-1", false)}))
	}
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{}))

	return deltaPass1Fixture{
		recorder:     recorder,
		folderDir:    folderDir,
		folderPath:   folderPath,
		baselineFile: baselineFile,
		newFile:      newFile,
	}
}

func Test_FindTerminalScanParams(t *testing.T) {
	t.Parallel()

	folderDir := filepath.FromSlash("/tmp/repo")
	targetFolder := types.FilePath(folderDir)
	uncleanedTargetFolder := types.FilePath(folderDir + string(filepath.Separator) + ".")
	otherFolder := types.FilePath(filepath.Join(folderDir, "other"))

	type scanEvent struct {
		malformedParams any
		product         product.Product
		folder          types.FilePath
		status          types.ScanStatus
		errMsg          string
		delta           types.DeltaStatus
	}

	tests := []struct {
		name                 string
		requiredSuccessScans int
		events               []scanEvent
		wantNil              bool
		wantStatus           types.ScanStatus
		wantFolder           types.FilePath
		wantDeltaApplied     bool
		wantErrContains      string
		wantScanErrMsg       string
	}{
		{
			name:                 "empty recorder returns nil",
			requiredSuccessScans: 1,
			wantNil:              true,
		},
		{
			name:                 "single scan ignores inProgress, mismatched product/folder (including errors), and normalizes PathKey",
			requiredSuccessScans: 1,
			events: []scanEvent{
				{product: product.ProductOpenSource, folder: targetFolder, status: types.ErrorStatus, errMsg: "oss error"},
				{product: product.ProductOpenSource, folder: targetFolder, status: types.Success},
				{product: product.ProductCode, folder: otherFolder, status: types.ErrorStatus, errMsg: "other folder error"},
				{product: product.ProductCode, folder: otherFolder, status: types.Success},
				{product: product.ProductCode, folder: targetFolder, status: types.InProgress},
				{product: product.ProductCode, folder: uncleanedTargetFolder, status: types.Success},
			},
			wantStatus: types.Success,
			wantFolder: uncleanedTargetFolder,
		},
		{
			name:                 "delta scan returns nil when only Pass 1 success is present",
			requiredSuccessScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.InProgress},
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: false}},
			},
			wantNil: true,
		},
		{
			name:                 "delta scan returns Pass 2 specifically when Pass 1 and Pass 2 succeed",
			requiredSuccessScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.InProgress},
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: false}},
				{product: product.ProductCode, folder: targetFolder, status: types.InProgress},
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: true}},
			},
			wantStatus:       types.Success,
			wantDeltaApplied: true,
		},
		{
			name:                 "delta scan succeeds when Pass 2 arrives before Pass 1",
			requiredSuccessScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: true}},
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: false}},
			},
			wantStatus:       types.Success,
			wantDeltaApplied: false,
		},
		{
			name:                 "fails fast on Pass 1 error without requiring Pass 2",
			requiredSuccessScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.ErrorStatus, errMsg: "working dir scan failed"},
			},
			wantStatus:     types.ErrorStatus,
			wantScanErrMsg: "working dir scan failed",
		},
		{
			name:                 "fails fast on Pass 2 error after Pass 1 success",
			requiredSuccessScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: false}},
				{product: product.ProductCode, folder: targetFolder, status: types.ErrorStatus, errMsg: "reference scan failed"},
			},
			wantStatus:     types.ErrorStatus,
			wantScanErrMsg: "reference scan failed",
		},
		{
			name:                 "fails fast on unexpected status on Pass 1 even when Pass 2 succeeds",
			requiredSuccessScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.ScanStatus("unknown")},
				{product: product.ProductCode, folder: targetFolder, status: types.Success},
			},
			wantStatus: types.ScanStatus("unknown"),
		},
		{
			name:                 "fails fast on blank status",
			requiredSuccessScans: 1,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.ScanStatus("")},
			},
			wantStatus: types.ScanStatus(""),
		},
		{
			name:                 "returns error immediately on malformed $/snyk.scan JSON params",
			requiredSuccessScans: 1,
			events: []scanEvent{
				{malformedParams: "not-an-object"},
			},
			wantErrContains: `failed to unmarshal $/snyk.scan params (raw="not-an-object")`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			recorder := &testsupport.JsonRPCRecorder{}

			for _, ev := range tc.events {
				if ev.malformedParams != nil {
					recorder.Record(buildNotification(t, "$/snyk.scan", ev.malformedParams))
					continue
				}
				recorder.Record(buildScanNotification(t, ev.product, ev.folder, ev.status, ev.errMsg, ev.delta))
			}

			params, err := findTerminalScanParams(
				recorder,
				types.PathKey(targetFolder),
				product.ProductCode.ToProductCodename(),
				tc.requiredSuccessScans,
			)

			if tc.wantErrContains != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tc.wantErrContains)
				assert.Nil(t, params)
				return
			}

			require.NoError(t, err)
			if tc.wantNil {
				assert.Nil(t, params)
				return
			}

			require.NotNil(t, params)
			assert.Equal(t, product.ProductCode.ToProductCodename(), params.Product)
			expectedFolder := targetFolder
			if tc.wantFolder != "" {
				expectedFolder = tc.wantFolder
			}
			assert.Equal(t, expectedFolder, params.FolderPath)
			assert.Equal(t, tc.wantStatus, params.Status)
			assert.Equal(t, tc.wantDeltaApplied, params.Delta.Applied)
			if tc.wantScanErrMsg != "" {
				require.NotNil(t, params.PresentableError)
				assert.Equal(t, tc.wantScanErrMsg, params.PresentableError.ErrorMessage)
			}
		})
	}
}

func Test_ValidateCompletedScanParams(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		params             *types.SnykScanParams
		wantErrContains    []string
		wantErrNotContains []string
		wantTransient      bool
		wantPresentableErr bool
	}{
		{
			name: "success returns nil",
			params: &types.SnykScanParams{
				Status:     types.Success,
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
			},
		},
		{
			name:            "nil params returns error",
			params:          nil,
			wantErrContains: []string{"no scan notification received"},
		},
		{
			name: "error status with non-transient PresentableError returns error",
			params: &types.SnykScanParams{
				Status:     types.ErrorStatus,
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
				PresentableError: &types.PresentableError{
					CliError: types.CliError{ErrorMessage: "working dir scan failed"},
				},
			},
			wantErrContains:    []string{"scan failed", "Product: code", "Folder: /tmp/repo", "working dir scan failed"},
			wantPresentableErr: true,
		},
		{
			name: "error status with nil PresentableError returns error without panic",
			params: &types.SnykScanParams{
				Status:     types.ErrorStatus,
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
			},
			wantErrContains:    []string{"scan failed", "Product: code", "Folder: /tmp/repo"},
			wantErrNotContains: []string{"<nil>"},
		},
		{
			name: "error status with transient 429 is classified as transient",
			params: &types.SnykScanParams{
				Status:     types.ErrorStatus,
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
				PresentableError: &types.PresentableError{
					CliError: types.CliError{ErrorMessage: `unexpected response status "429"`},
				},
			},
			wantErrContains: []string{"code", "/tmp/repo", `unexpected response status "429"`},
			wantTransient:   true,
		},
		{
			name: "error status with transient Too Many Requests is classified as transient",
			params: &types.SnykScanParams{
				Status:     types.ErrorStatus,
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
				PresentableError: &types.PresentableError{
					CliError: types.CliError{ErrorMessage: "Too Many Requests"},
				},
			},
			wantErrContains: []string{"code", "/tmp/repo", "Too Many Requests"},
			wantTransient:   true,
		},
		{
			name: "error status with transient Client request cannot be processed is classified as transient",
			params: &types.SnykScanParams{
				Status:     types.ErrorStatus,
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
				PresentableError: &types.PresentableError{
					CliError: types.CliError{ErrorMessage: "Client request cannot be processed"},
				},
			},
			wantErrContains: []string{"code", "/tmp/repo", "Client request cannot be processed"},
			wantTransient:   true,
		},
		{
			name: "unexpected status returns error",
			params: &types.SnykScanParams{
				Status:     types.ScanStatus("unknown"),
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
			},
			wantErrContains: []string{"unexpected scan status", "unknown"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := validateCompletedScanParams(tc.params)
			if len(tc.wantErrContains) == 0 {
				require.NoError(t, err)
				return
			}

			require.Error(t, err)
			for _, fragment := range tc.wantErrContains {
				assert.ErrorContains(t, err, fragment)
			}
			for _, forbidden := range tc.wantErrNotContains {
				assert.NotContains(t, err.Error(), forbidden)
			}
			assert.Equal(t, tc.wantTransient, errors.Is(err, errTransientScan))
			var pe types.PresentableError
			assert.Equal(t, tc.wantPresentableErr, errors.As(err, &pe))
			if tc.wantPresentableErr {
				assert.Equal(t, tc.params.PresentableError.ErrorMessage, pe.ErrorMessage)
			}
		})
	}
}

func Test_CheckForDeltaScanParams_NewVulns_NormalOrder(t *testing.T) {
	t.Parallel()

	fix := setupDeltaPass1(t, true)
	scanRecorder := newPollTriggeredRecorder(
		fix.recorder,
		"$/snyk.scan",
		buildDiagnosticsNotification(t, fix.baselineFile, []types.Diagnostic{}),
		buildDiagnosticsNotification(t, fix.newFile, []types.Diagnostic{makeCodeDiagnostic(fix.newFile, "new-1", true)}),
		buildScanNotification(t, product.ProductCode, fix.folderPath, types.Success, "", types.DeltaStatus{}),
	)

	checkForDeltaScanParams(t, scanRecorder, fix.folderDir, product.ProductCode)
	assert.Equal(t, int64(2), scanRecorder.polls.Load())
	require.Len(t, fix.recorder.FindNotificationsByMethod("$/snyk.scan"), 2, "checkForDeltaScanParams must wait for Pass 2 $/snyk.scan")

	uncleanedExpectedPath := fix.folderDir + string(filepath.Separator) + "." + string(filepath.Separator) + "vulns.js"
	assertDeltaNewIssuesInFile(t, fix.recorder, product.ProductCode, fix.folderPath, uncleanedExpectedPath)
}

func Test_AssertDeltaNewIssuesInFile_WaitsForPass2Diagnostics(t *testing.T) {
	t.Parallel()

	fix := setupDeltaPass1(t, true)
	fix.recorder.Record(buildDiagnosticsNotification(t, fix.newFile, []types.Diagnostic{makeCodeDiagnostic(fix.newFile, "new-1", true)}))
	fix.recorder.Record(buildScanNotification(t, product.ProductCode, fix.folderPath, types.Success, "", types.DeltaStatus{}))

	diagRecorder := newPollTriggeredRecorder(
		fix.recorder,
		"textDocument/publishDiagnostics",
		buildDiagnosticsNotification(t, fix.baselineFile, []types.Diagnostic{}),
	)

	expectedNewFilePath := filepath.Clean(string(fix.newFile))
	assertDeltaNewIssuesInFile(t, diagRecorder, product.ProductCode, fix.folderPath, expectedNewFilePath)
	assert.Equal(t, int64(2), diagRecorder.polls.Load())

	issues := getIssueListFromPublishDiagnosticsNotification(t, fix.recorder, product.ProductCode, fix.folderPath)
	require.Len(t, issues, 1)
	assert.True(t, issues[0].IsNew)
	assert.Equal(t, expectedNewFilePath, filepath.Clean(string(issues[0].FilePath)))
}

func Test_DeltaNewIssuesFailureMessage(t *testing.T) {
	t.Parallel()

	folderDir := filepath.FromSlash("/tmp/repo")
	expectedFile := filepath.Join(folderDir, "vulns.js")
	uncleanedExpectedFile := folderDir + string(filepath.Separator) + "." + string(filepath.Separator) + "vulns.js"
	wrongFile := filepath.Join(folderDir, "app.js")

	tests := []struct {
		name         string
		issues       []types.ScanIssue
		expectedPath string
		want         string
	}{
		{
			name:         "empty diagnostics",
			issues:       nil,
			expectedPath: expectedFile,
			want:         "no diagnostics received",
		},
		{
			name: "all issues have IsNew=false",
			issues: []types.ScanIssue{
				{Id: "base-1", FilePath: types.FilePath(expectedFile), IsNew: false},
				{Id: "base-2", FilePath: types.FilePath(expectedFile), IsNew: false},
			},
			expectedPath: expectedFile,
			want:         "diagnostics received but no issues with IsNew=true",
		},
		{
			name: "mixed IsNew=true and stale IsNew=false issues",
			issues: []types.ScanIssue{
				{Id: "new-1", FilePath: types.FilePath(expectedFile), IsNew: true},
				{Id: "base-1", FilePath: types.FilePath(wrongFile), IsNew: false},
			},
			expectedPath: expectedFile,
			want:         "stale diagnostics with IsNew=false still present alongside IsNew=true issues",
		},
		{
			name: "IsNew=true issue in wrong file reports expected and actual paths",
			issues: []types.ScanIssue{
				{Id: "new-1", FilePath: types.FilePath(wrongFile), IsNew: true},
			},
			expectedPath: expectedFile,
			want:         fmt.Sprintf("expected new issue filepath %q, got %q", expectedFile, wrongFile),
		},
		{
			name: "all issues have IsNew=true in expected file",
			issues: []types.ScanIssue{
				{Id: "new-1", FilePath: types.FilePath(expectedFile), IsNew: true},
			},
			expectedPath: expectedFile,
			want:         "",
		},
		{
			name: "IsNew=true issue in expected file with uncleaned path succeeds",
			issues: []types.ScanIssue{
				{Id: "new-1", FilePath: types.FilePath(expectedFile), IsNew: true},
				{Id: "new-2", FilePath: types.FilePath(filepath.Join(folderDir, "sub") + string(filepath.Separator) + ".." + string(filepath.Separator) + "vulns.js"), IsNew: true},
			},
			expectedPath: uncleanedExpectedFile,
			want:         "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, deltaNewIssuesFailureMessage(tc.issues, tc.expectedPath))
		})
	}
}

func Test_CheckForDeltaScanParams_NoNewIssuesFound_ReorderedByClient(t *testing.T) {
	t.Parallel()

	fix := setupDeltaPass1(t, false)
	fix.recorder.Record(buildScanNotification(t, product.ProductCode, fix.folderPath, types.Success, "", types.DeltaStatus{}))

	checkForDeltaScanParams(t, fix.recorder, fix.folderDir, product.ProductCode)

	diagRecorder := newPollTriggeredRecorder(
		fix.recorder,
		"textDocument/publishDiagnostics",
		buildDiagnosticsNotification(t, fix.baselineFile, []types.Diagnostic{}),
	)

	assertDeltaNoNewIssues(t, diagRecorder, product.ProductCode, fix.folderPath)
	assert.Equal(t, int64(2), diagRecorder.polls.Load())
}

func Test_AssertDeltaNoNewIssues_AllowsZeroBaselineNotifications(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)
	unrelatedFile := types.FilePath(filepath.Join(t.TempDir(), "other.js"))

	recorder.Record(buildDiagnosticsNotification(t, unrelatedFile, []types.Diagnostic{makeCodeDiagnostic(unrelatedFile, "other-1", false)}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{}))

	checkForDeltaScanParams(t, recorder, folderDir, product.ProductCode)

	diagRecorder := newPollTriggeredRecorder(recorder, "textDocument/publishDiagnostics")
	assertDeltaNoNewIssues(t, diagRecorder, product.ProductCode, folderPath)
	assert.Equal(t, int64(1), diagRecorder.polls.Load(), "assertDeltaNoNewIssues must succeed immediately when no diagnostics were emitted for folderPath")
}

func Test_GetPublishedProductIssuesForFolder(t *testing.T) {
	t.Parallel()

	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)
	fileA := types.FilePath(filepath.Join(folderDir, "app.js"))
	fileB := types.FilePath(filepath.Join(folderDir, "vulns.js"))
	outsideDir := t.TempDir()
	outsideFile := types.FilePath(filepath.Join(outsideDir, "other.js"))

	makeSnykErrorDiagnostic := func(p product.Product, filePath types.FilePath) types.Diagnostic {
		return types.Diagnostic{
			Code:    "Snyk Error",
			Source:  string(p),
			Message: "scan error",
			Data: types.ScanIssue{
				Id:       "err-1",
				FilePath: filePath,
			},
		}
	}

	type diagEvent struct {
		malformedParams any
		filePath        types.FilePath
		diags           []types.Diagnostic
	}

	tests := []struct {
		name            string
		events          []diagEvent
		wantIssueIDs    []string
		wantErrContains string
	}{
		{
			name: "empty recorder returns no issues",
		},
		{
			name: "latest-per-URI replaces earlier diagnostics and empty diagnostics clears URI",
			events: []diagEvent{
				{filePath: fileA, diags: []types.Diagnostic{makeDiagnostic(product.ProductCode, fileA, "a-1", false)}},
				{filePath: fileB, diags: []types.Diagnostic{makeDiagnostic(product.ProductCode, fileB, "b-1", false)}},
				{filePath: fileA, diags: []types.Diagnostic{makeDiagnostic(product.ProductCode, fileA, "a-2", false)}},
				{filePath: fileB, diags: []types.Diagnostic{}},
			},
			wantIssueIDs: []string{"a-2"},
		},
		{
			name: "multiple URIs are returned in deterministic sorted URI order",
			events: []diagEvent{
				{filePath: fileB, diags: []types.Diagnostic{makeDiagnostic(product.ProductCode, fileB, "b-1", false)}},
				{filePath: fileA, diags: []types.Diagnostic{makeDiagnostic(product.ProductCode, fileA, "a-1", false)}},
			},
			wantIssueIDs: []string{"a-1", "b-1"},
		},
		{
			name: "Snyk Error diagnostic on folderPath is ignored",
			events: []diagEvent{
				{filePath: fileA, diags: []types.Diagnostic{makeSnykErrorDiagnostic(product.ProductCode, fileA)}},
			},
		},
		{
			name: "non-target product diagnostic on folderPath is ignored",
			events: []diagEvent{
				{filePath: fileA, diags: []types.Diagnostic{makeDiagnostic(product.ProductOpenSource, fileA, "oss-1", false)}},
			},
		},
		{
			name: "diagnostics outside folderPath are ignored",
			events: []diagEvent{
				{filePath: outsideFile, diags: []types.Diagnostic{makeDiagnostic(product.ProductCode, outsideFile, "out-1", false)}},
			},
		},
		{
			name: "mixed Snyk Error, non-target product, and target product diagnostics returns only target product issues",
			events: []diagEvent{
				{
					filePath: fileA,
					diags: []types.Diagnostic{
						makeSnykErrorDiagnostic(product.ProductCode, fileA),
						makeDiagnostic(product.ProductOpenSource, fileA, "oss-1", false),
						makeDiagnostic(product.ProductCode, fileA, "code-1", false),
					},
				},
			},
			wantIssueIDs: []string{"code-1"},
		},
		{
			name: "malformed JSON params returns wrapped error containing raw payload",
			events: []diagEvent{
				{malformedParams: "not-an-object"},
			},
			wantErrContains: `failed to unmarshal textDocument/publishDiagnostics params (raw="not-an-object")`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			recorder := &testsupport.JsonRPCRecorder{}
			for _, ev := range tc.events {
				if ev.malformedParams != nil {
					recorder.Record(buildNotification(t, "textDocument/publishDiagnostics", ev.malformedParams))
					continue
				}
				recorder.Record(buildDiagnosticsNotification(t, ev.filePath, ev.diags))
			}

			issues, err := getPublishedProductIssuesForFolder(recorder, product.ProductCode, folderPath)
			if tc.wantErrContains != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tc.wantErrContains)
				assert.Nil(t, issues)
				return
			}

			require.NoError(t, err)
			if len(tc.wantIssueIDs) == 0 {
				assert.Empty(t, issues)
				return
			}
			gotIDs := make([]string, 0, len(issues))
			for _, issue := range issues {
				gotIDs = append(gotIDs, issue.Id)
			}
			assert.Equal(t, tc.wantIssueIDs, gotIDs)
		})
	}
}

func Test_CheckForScanParams_SingleScanSuccess(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := filepath.FromSlash("/tmp/repo")
	folderPath := types.FilePath(folderDir)

	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.InProgress, "", types.DeltaStatus{}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{}))

	scanRecorder := newPollTriggeredRecorder(recorder, "$/snyk.scan")
	checkForScanParams(t, scanRecorder, folderDir, product.ProductCode)
	assert.Equal(t, int64(1), scanRecorder.polls.Load(), "checkForScanParams must not redundantly re-poll after finding terminal scan params")
}

func Test_PollUntil(t *testing.T) {
	t.Parallel()

	t.Run("immediate success returns after 1 call", func(t *testing.T) {
		t.Parallel()

		calls := 0
		val, err := pollUntil(t.Context(), 10*time.Second, func() (string, bool, error) {
			calls++
			return "ready", true, nil
		})
		require.NoError(t, err)
		assert.Equal(t, "ready", val)
		assert.Equal(t, 1, calls)
	})

	t.Run("retries until done", func(t *testing.T) {
		t.Parallel()

		calls := 0
		val, err := pollUntil(t.Context(), 5*time.Second, func() (int, bool, error) {
			calls++
			if calls < 3 {
				return 0, false, nil
			}
			return 42, true, nil
		})
		require.NoError(t, err)
		assert.Equal(t, 42, val)
		assert.Equal(t, 3, calls)
	})

	t.Run("fail-fast error returns immediately without waiting maxWait", func(t *testing.T) {
		t.Parallel()

		sentinel := errors.New("boom")
		calls := 0
		val, err := pollUntil(t.Context(), 10*time.Second, func() (string, bool, error) {
			calls++
			return "", true, sentinel
		})
		require.ErrorIs(t, err, sentinel)
		assert.Empty(t, val)
		assert.Equal(t, 1, calls)
	})

	t.Run("fail-fast error with done=false returns immediately without waiting maxWait", func(t *testing.T) {
		t.Parallel()

		sentinel := errors.New("boom")
		calls := 0
		val, err := pollUntil(t.Context(), 10*time.Second, func() (string, bool, error) {
			calls++
			return "partial", false, sentinel
		})
		require.ErrorIs(t, err, sentinel)
		assert.Equal(t, "partial", val)
		assert.Equal(t, 1, calls)
	})

	t.Run("fail-fast error with done=false on later tick returns immediately", func(t *testing.T) {
		t.Parallel()

		sentinel := errors.New("boom-later")
		calls := 0
		val, err := pollUntil(t.Context(), 10*time.Second, func() (string, bool, error) {
			calls++
			if calls == 1 {
				return "attempt-1", false, nil
			}
			return "attempt-2", false, sentinel
		})
		require.ErrorIs(t, err, sentinel)
		assert.Equal(t, "attempt-2", val)
		assert.Equal(t, 2, calls)
	})

	t.Run("timeout returns last value and context.DeadlineExceeded", func(t *testing.T) {
		t.Parallel()

		val, err := pollUntil(t.Context(), 15*time.Millisecond, func() (string, bool, error) {
			return "last-before-timeout", false, nil
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, "last-before-timeout", val)
	})

	t.Run("cancellation returns last value and context.Canceled", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		calls := 0
		val, err := pollUntil(ctx, 10*time.Second, func() (string, bool, error) {
			calls++
			if calls == 2 {
				cancel()
			}
			return fmt.Sprintf("attempt-%d", calls), false, nil
		})
		require.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, fmt.Sprintf("attempt-%d", calls), val)
		assert.GreaterOrEqual(t, calls, 2)
	})
}

var _ assert.TestingT = (*recordingTestingT)(nil)

type recordingTestingT struct {
	failNowCalled bool
	messages      []string
}

func (r *recordingTestingT) Errorf(format string, args ...any) {
	r.messages = append(r.messages, fmt.Sprintf(format, args...))
}

func (r *recordingTestingT) FailNow() {
	r.failNowCalled = true
	runtime.Goexit()
}

func Test_GetIssueListFromPublishDiagnosticsNotification_DoesNotFailNowOnError(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	recorder.Record(buildNotification(t, "textDocument/publishDiagnostics", "not-an-object"))

	fakeT := &recordingTestingT{}
	resCh := make(chan []types.ScanIssue, 1)
	go func() {
		defer close(resCh)
		resCh <- getIssueListFromPublishDiagnosticsNotification(
			fakeT,
			recorder,
			product.ProductCode,
			types.FilePath(filepath.FromSlash("/tmp/repo")),
		)
	}()

	issues, returned := <-resCh
	require.True(t, returned, "must return instead of calling t.FailNow() inside a child goroutine")
	assert.False(t, fakeT.failNowCalled)
	assert.Nil(t, issues)
	require.Len(t, fakeT.messages, 1)
	assert.Contains(t, fakeT.messages[0], "failed to unmarshal textDocument/publishDiagnostics params")
}

func Test_WaitForTerminalScanParams(t *testing.T) {
	t.Parallel()

	folderDir := filepath.FromSlash("/tmp/repo")

	t.Run("fails fast on malformed payload without waiting maxWait", func(t *testing.T) {
		t.Parallel()

		recorder := &testsupport.JsonRPCRecorder{}
		recorder.Record(buildNotification(t, "$/snyk.scan", "not-an-object"))
		pollRecorder := newPollTriggeredRecorder(recorder, "$/snyk.scan")

		params, err := waitForTerminalScanParams(t.Context(), pollRecorder, folderDir, product.ProductCode, 10*time.Second, 1)
		require.Error(t, err)
		assert.Nil(t, params)
		assert.ErrorContains(t, err, `failed to unmarshal $/snyk.scan params`)
		assert.Equal(t, int64(1), pollRecorder.polls.Load())
	})

	t.Run("wraps timeout error with product, folder, and deadline context", func(t *testing.T) {
		t.Parallel()

		maxWait := 15 * time.Millisecond
		recorder := &testsupport.JsonRPCRecorder{}
		params, err := waitForTerminalScanParams(t.Context(), recorder, folderDir, product.ProductCode, maxWait, 1)
		require.Error(t, err)
		assert.Nil(t, params)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.ErrorContains(t, err, "scan did not complete")
		assert.ErrorContains(t, err, product.ProductCode.ToProductCodename())
		assert.ErrorContains(t, err, folderDir)
		assert.ErrorContains(t, err, maxWait.String())
	})

	t.Run("wraps cancellation error with product and folder context", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		recorder := &testsupport.JsonRPCRecorder{}
		params, err := waitForTerminalScanParams(ctx, recorder, folderDir, product.ProductCode, 10*time.Second, 1)
		require.Error(t, err)
		assert.Nil(t, params)
		assert.ErrorIs(t, err, context.Canceled)
		assert.ErrorContains(t, err, "canceled waiting for scan")
		assert.ErrorContains(t, err, product.ProductCode.ToProductCodename())
		assert.ErrorContains(t, err, folderDir)
	})
}

func Test_WaitForDeltaDiagnostics(t *testing.T) {
	t.Parallel()

	folderDir := filepath.FromSlash("/tmp/repo")
	folderPath := types.FilePath(folderDir)

	t.Run("fails fast on malformed payload without waiting maxWait", func(t *testing.T) {
		t.Parallel()

		recorder := &testsupport.JsonRPCRecorder{}
		recorder.Record(buildNotification(t, "textDocument/publishDiagnostics", "not-an-object"))
		pollRecorder := newPollTriggeredRecorder(recorder, "textDocument/publishDiagnostics")

		err := waitForDeltaDiagnostics(t.Context(), pollRecorder, product.ProductCode, folderPath, 10*time.Second, func(_ []types.ScanIssue) string {
			assert.Fail(t, "check callback must not be invoked on unmarshal error")
			return ""
		})
		require.Error(t, err)
		assert.ErrorContains(t, err, `failed to unmarshal textDocument/publishDiagnostics params`)
		assert.Equal(t, int64(1), pollRecorder.polls.Load())
	})

	t.Run("wraps timeout error with last failure reason", func(t *testing.T) {
		t.Parallel()

		maxWait := 15 * time.Millisecond
		recorder := &testsupport.JsonRPCRecorder{}
		err := waitForDeltaDiagnostics(t.Context(), recorder, product.ProductCode, folderPath, maxWait, func(_ []types.ScanIssue) string {
			return "expected 0 issues, got 2"
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.ErrorContains(t, err, "delta diagnostics condition not satisfied")
		assert.ErrorContains(t, err, string(product.ProductCode))
		assert.ErrorContains(t, err, string(folderPath))
		assert.ErrorContains(t, err, maxWait.String())
		assert.ErrorContains(t, err, "expected 0 issues, got 2")
	})

	t.Run("wraps cancellation error with last failure reason", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		recorder := &testsupport.JsonRPCRecorder{}
		err := waitForDeltaDiagnostics(ctx, recorder, product.ProductCode, folderPath, 10*time.Second, func(_ []types.ScanIssue) string {
			return "still waiting"
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
		assert.ErrorContains(t, err, "canceled waiting for delta diagnostics")
		assert.ErrorContains(t, err, string(product.ProductCode))
		assert.ErrorContains(t, err, string(folderPath))
		assert.ErrorContains(t, err, "(last failure: still waiting)")
	})
}
