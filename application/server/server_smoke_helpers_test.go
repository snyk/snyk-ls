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
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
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

func makeCodeDiagnostic(filePath types.FilePath, id string, isNew bool) types.Diagnostic {
	return types.Diagnostic{
		Source:  string(product.ProductCode),
		Message: "test finding " + id,
		Data: types.ScanIssue{
			Id:       id,
			FilePath: filePath,
			IsNew:    isNew,
		},
	}
}

func buildCodeDiagnosticsNotification(t *testing.T, filePath types.FilePath, diags []types.Diagnostic) jrpc2.Request {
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

func Test_FindCompletedScanParams(t *testing.T) {
	t.Parallel()

	targetFolder := func(folderDir string) types.FilePath { return types.FilePath(folderDir) }
	uncleanedTargetFolder := func(folderDir string) types.FilePath {
		return types.FilePath(folderDir + string(filepath.Separator) + ".")
	}
	otherFolder := func(folderDir string) types.FilePath { return types.FilePath(filepath.Join(folderDir, "other")) }

	type scanEvent struct {
		malformedParams any
		product         product.Product
		folder          func(folderDir string) types.FilePath
		status          types.ScanStatus
		errMsg          string
		delta           types.DeltaStatus
	}

	tests := []struct {
		name              string
		minCompletedScans int
		events            []scanEvent
		wantNil           bool
		wantStatus        types.ScanStatus
		wantDeltaApplied  bool
		wantErrContains   string
		wantScanErrMsg    string
	}{
		{
			name:              "single scan ignores inProgress, mismatched product/folder (including errors), and normalizes PathKey",
			minCompletedScans: 1,
			events: []scanEvent{
				{product: product.ProductOpenSource, folder: targetFolder, status: types.ErrorStatus, errMsg: "oss error"},
				{product: product.ProductOpenSource, folder: targetFolder, status: types.Success},
				{product: product.ProductCode, folder: otherFolder, status: types.ErrorStatus, errMsg: "other folder error"},
				{product: product.ProductCode, folder: otherFolder, status: types.Success},
				{product: product.ProductCode, folder: targetFolder, status: types.InProgress},
				{product: product.ProductCode, folder: uncleanedTargetFolder, status: types.Success},
			},
			wantStatus: types.Success,
		},
		{
			name:              "delta scan returns nil when only Pass 1 success is present",
			minCompletedScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.InProgress},
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: false}},
			},
			wantNil: true,
		},
		{
			name:              "delta scan returns Pass 2 specifically when Pass 1 and Pass 2 succeed",
			minCompletedScans: 2,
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
			name:              "fails fast on Pass 1 error without requiring Pass 2",
			minCompletedScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.ErrorStatus, errMsg: "working dir scan failed"},
			},
			wantStatus:     types.ErrorStatus,
			wantScanErrMsg: "working dir scan failed",
		},
		{
			name:              "fails fast on Pass 2 error after Pass 1 success",
			minCompletedScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.Success, delta: types.DeltaStatus{Requested: true, Applied: false}},
				{product: product.ProductCode, folder: targetFolder, status: types.ErrorStatus, errMsg: "reference scan failed"},
			},
			wantStatus:     types.ErrorStatus,
			wantScanErrMsg: "reference scan failed",
		},
		{
			name:              "fails fast on unexpected status on Pass 1 even when Pass 2 succeeds",
			minCompletedScans: 2,
			events: []scanEvent{
				{product: product.ProductCode, folder: targetFolder, status: types.ScanStatus("unknown")},
				{product: product.ProductCode, folder: targetFolder, status: types.Success},
			},
			wantStatus: types.ScanStatus("unknown"),
		},
		{
			name:              "returns error immediately on malformed $/snyk.scan JSON params",
			minCompletedScans: 1,
			events: []scanEvent{
				{malformedParams: "not-an-object"},
			},
			wantErrContains: "failed to unmarshal $/snyk.scan params",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			recorder := &testsupport.JsonRPCRecorder{}
			folderDir := t.TempDir()

			for _, ev := range tc.events {
				if ev.malformedParams != nil {
					recorder.Record(buildNotification(t, "$/snyk.scan", ev.malformedParams))
					continue
				}
				recorder.Record(buildScanNotification(t, ev.product, ev.folder(folderDir), ev.status, ev.errMsg, ev.delta))
			}

			params, err := findCompletedScanParams(
				recorder,
				types.PathKey(types.FilePath(folderDir)),
				product.ProductCode.ToProductCodename(),
				tc.minCompletedScans,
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
		name            string
		params          *types.SnykScanParams
		wantErrContains string
		wantTransient   bool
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
			wantErrContains: "no scan notification received",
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
			wantErrContains: "working dir scan failed",
		},
		{
			name: "error status with nil PresentableError returns error without panic",
			params: &types.SnykScanParams{
				Status:     types.ErrorStatus,
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
			},
			wantErrContains: "scan failed",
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
			wantErrContains: `"429"`,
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
			wantErrContains: "Too Many Requests",
			wantTransient:   true,
		},
		{
			name: "unexpected status returns error",
			params: &types.SnykScanParams{
				Status:     types.ScanStatus("unknown"),
				Product:    product.ProductCode.ToProductCodename(),
				FolderPath: "/tmp/repo",
			},
			wantErrContains: "unexpected scan status: unknown",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := validateCompletedScanParams(tc.params)
			if tc.wantErrContains == "" {
				require.NoError(t, err)
				return
			}

			require.Error(t, err)
			assert.ErrorContains(t, err, tc.wantErrContains)
			assert.Equal(t, tc.wantTransient, errors.Is(err, errTransientScan))
		})
	}
}

func Test_CheckForDeltaScanParams_NewVulns_NormalOrder(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)
	baselineFile := types.FilePath(filepath.Join(folderDir, "app.js"))
	newFile := types.FilePath(filepath.Join(folderDir, "vulns.js"))

	// Pass 1 (WorkingDirectory): fail-open diagnostics (IsNew=false) followed by $/snyk.scan #1.
	recorder.Record(buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{makeCodeDiagnostic(baselineFile, "base-1", false)}))
	recorder.Record(buildCodeDiagnosticsNotification(t, newFile, []types.Diagnostic{makeCodeDiagnostic(newFile, "new-1", false)}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: false}))

	// Pre-build Pass 2 notifications on main test goroutine so spawned goroutine never calls require.*.
	pass2Requests := []jrpc2.Request{
		buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{}),
		buildCodeDiagnosticsNotification(t, newFile, []types.Diagnostic{makeCodeDiagnostic(newFile, "new-1", true)}),
		buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: true}),
	}

	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(wg.Wait)
	go func() {
		defer wg.Done()
		time.Sleep(20 * time.Millisecond)
		for _, req := range pass2Requests {
			recorder.Record(req)
		}
	}()

	checkForDeltaScanParams(t, recorder, folderDir, product.ProductCode)
	require.Len(t, recorder.FindNotificationsByMethod("$/snyk.scan"), 2, "checkForDeltaScanParams must wait for Pass 2 $/snyk.scan")
	assertDeltaNewIssuesInFile(t, recorder, folderPath, filepath.Clean(string(newFile)))
}

func Test_CheckForDeltaScanParams_NewVulns_ReorderedByClient(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)
	baselineFile := types.FilePath(filepath.Join(folderDir, "app.js"))
	newFile := types.FilePath(filepath.Join(folderDir, "vulns.js"))

	// Pass 1 fail-open diagnostics + $/snyk.scan #1 + $/snyk.scan #2 recorded BEFORE Pass 2 diagnostics
	// (simulating jrpc2.Client.accept goroutine reordering).
	recorder.Record(buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{makeCodeDiagnostic(baselineFile, "base-1", false)}))
	recorder.Record(buildCodeDiagnosticsNotification(t, newFile, []types.Diagnostic{makeCodeDiagnostic(newFile, "new-1", false)}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: false}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: true}))

	pass2Diagnostics := []jrpc2.Request{
		buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{}),
		buildCodeDiagnosticsNotification(t, newFile, []types.Diagnostic{makeCodeDiagnostic(newFile, "new-1", true)}),
	}

	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(wg.Wait)
	go func() {
		defer wg.Done()
		time.Sleep(20 * time.Millisecond)
		for _, req := range pass2Diagnostics {
			recorder.Record(req)
		}
	}()

	checkForDeltaScanParams(t, recorder, folderDir, product.ProductCode)
	assertDeltaNewIssuesInFile(t, recorder, folderPath, filepath.Clean(string(newFile)))
}

func Test_CheckForDeltaScanParams_NewVulns_PartialPass2ReorderedByClient(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)
	baselineFile := types.FilePath(filepath.Join(folderDir, "app.js"))
	newFile := types.FilePath(filepath.Join(folderDir, "vulns.js"))

	// Pass 1 diagnostics + $/snyk.scan #1 + vulns.js Pass 2 (IsNew=true) + $/snyk.scan #2 are recorded,
	// while app.js Pass 2 clearing notification arrives later due to client goroutine reordering.
	recorder.Record(buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{makeCodeDiagnostic(baselineFile, "base-1", false)}))
	recorder.Record(buildCodeDiagnosticsNotification(t, newFile, []types.Diagnostic{makeCodeDiagnostic(newFile, "new-1", false)}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: false}))
	recorder.Record(buildCodeDiagnosticsNotification(t, newFile, []types.Diagnostic{makeCodeDiagnostic(newFile, "new-1", true)}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: true}))

	// Pre-build clearing notification on main test goroutine so spawned goroutine never calls require.*.
	baselineClear := buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{})

	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(wg.Wait)
	go func() {
		defer wg.Done()
		time.Sleep(20 * time.Millisecond)
		recorder.Record(baselineClear)
	}()

	checkForDeltaScanParams(t, recorder, folderDir, product.ProductCode)
	expectedNewFilePath := filepath.Clean(string(newFile))
	assertDeltaNewIssuesInFile(t, recorder, folderPath, expectedNewFilePath)

	issues := getIssueListFromPublishDiagnosticsNotification(t, recorder, product.ProductCode, folderPath)
	require.Len(t, issues, 1)
	assert.True(t, issues[0].IsNew)
	assert.Equal(t, expectedNewFilePath, filepath.Clean(string(issues[0].FilePath)))
}

func Test_DeltaDiagnosticsFailureMessage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		issues []types.ScanIssue
		want   string
	}{
		{
			name:   "empty diagnostics",
			issues: nil,
			want:   "no diagnostics received",
		},
		{
			name: "all issues have IsNew=false",
			issues: []types.ScanIssue{
				{Id: "base-1", IsNew: false},
				{Id: "base-2", IsNew: false},
			},
			want: "diagnostics received but no issues with IsNew=true",
		},
		{
			name: "mixed IsNew=true and stale IsNew=false issues",
			issues: []types.ScanIssue{
				{Id: "new-1", IsNew: true},
				{Id: "base-1", IsNew: false},
			},
			want: "diagnostics received with stale IsNew=false issues still present",
		},
		{
			name: "all issues have IsNew=true",
			issues: []types.ScanIssue{
				{Id: "new-1", IsNew: true},
			},
			want: "diagnostics did not settle within timeout",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, deltaDiagnosticsFailureMessage(tc.issues))
		})
	}
}

func Test_CheckForDeltaScanParams_NoNewIssuesFound_ReorderedByClient(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)
	baselineFile := types.FilePath(filepath.Join(folderDir, "app.js"))

	// Pass 1 fail-open diagnostics + $/snyk.scan #1 + $/snyk.scan #2 recorded BEFORE Pass 2 clearing diagnostics
	// (simulating jrpc2.Client.accept goroutine reordering).
	recorder.Record(buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{makeCodeDiagnostic(baselineFile, "base-1", false)}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: false}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{Requested: true, Applied: true}))

	pass2ClearDiagnostics := buildCodeDiagnosticsNotification(t, baselineFile, []types.Diagnostic{})

	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(wg.Wait)
	go func() {
		defer wg.Done()
		time.Sleep(20 * time.Millisecond)
		recorder.Record(pass2ClearDiagnostics)
	}()

	checkForDeltaScanParams(t, recorder, folderDir, product.ProductCode)
	assertDeltaNoNewIssues(t, recorder, folderPath)
}

func Test_CheckForScanParams_SingleScanSuccess(t *testing.T) {
	t.Parallel()

	recorder := &testsupport.JsonRPCRecorder{}
	folderDir := t.TempDir()
	folderPath := types.FilePath(folderDir)

	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.InProgress, "", types.DeltaStatus{}))
	recorder.Record(buildScanNotification(t, product.ProductCode, folderPath, types.Success, "", types.DeltaStatus{}))

	checkForScanParams(t, recorder, folderDir, product.ProductCode)
}
