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
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	sglsp "github.com/sourcegraph/go-lsp"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/uri"
)

type notificationFinder interface {
	FindNotificationsByMethod(method string) []jrpc2.Request
}

const defaultScanParamsTimeout = 5 * time.Minute

func checkForScanParams(t *testing.T, jsonRPCRecorder notificationFinder, cloneTargetDir string, p product.Product) {
	t.Helper()
	checkForScanParamsWithMaxWait(t, jsonRPCRecorder, cloneTargetDir, p, defaultScanParamsTimeout)
}

// checkForDeltaScanParams waits for both terminal $/snyk.scan notifications emitted by a
// delta-enabled folder scan (Pass 1 WorkingDirectory fail-open + Pass 2 Reference delta).
// Requires SettingScanNetNew=true on the folder/global configuration.
func checkForDeltaScanParams(t *testing.T, jsonRPCRecorder notificationFinder, cloneTargetDir string, p product.Product) {
	t.Helper()
	checkForCompletedScanParams(t, jsonRPCRecorder, cloneTargetDir, p, defaultScanParamsTimeout, 2)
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

func checkForScanParamsWithMaxWait(t *testing.T, jsonRPCRecorder notificationFinder, cloneTargetDir string, p product.Product, maxWait time.Duration) {
	t.Helper()
	checkForCompletedScanParams(t, jsonRPCRecorder, cloneTargetDir, p, maxWait, 1)
}

func checkForCompletedScanParams(
	t *testing.T,
	jsonRPCRecorder notificationFinder,
	cloneTargetDir string,
	p product.Product,
	maxWait time.Duration,
	requiredSuccessScans int,
) {
	t.Helper()
	require.GreaterOrEqual(t, requiredSuccessScans, 1, "requiredSuccessScans must be >= 1")

	scanParams, err := waitForTerminalScanParams(
		t.Context(),
		jsonRPCRecorder,
		cloneTargetDir,
		p,
		maxWait,
		requiredSuccessScans,
	)
	require.NoError(t, err)

	err = validateCompletedScanParams(scanParams)
	if errors.Is(err, errTransientScan) {
		t.Skipf("skipping: %v", err)
	}
	require.NoError(t, err)
}

func pollUntil[T any](
	ctx context.Context,
	maxWait time.Duration,
	eval func() (value T, done bool, err error),
	cancelMsg string,
	timeoutMsg string,
) (T, error) {
	if value, done, err := eval(); done {
		return value, err
	}

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	timer := time.NewTimer(maxWait)
	defer timer.Stop()

	var zero T
	for {
		select {
		case <-ctx.Done():
			return zero, fmt.Errorf("%s: %w", cancelMsg, ctx.Err())
		case <-timer.C:
			return zero, errors.New(timeoutMsg)
		case <-ticker.C:
			if value, done, err := eval(); done {
				return value, err
			}
		}
	}
}

func waitForTerminalScanParams(
	ctx context.Context,
	jsonRPCRecorder notificationFinder,
	cloneTargetDir string,
	p product.Product,
	maxWait time.Duration,
	requiredSuccessScans int,
) (*types.SnykScanParams, error) {
	expectedFolderKey := types.PathKey(types.FilePath(cloneTargetDir))
	productCodename := p.ToProductCodename()
	return pollUntil(
		ctx,
		maxWait,
		func() (*types.SnykScanParams, bool, error) {
			params, err := findTerminalScanParams(jsonRPCRecorder, expectedFolderKey, productCodename, requiredSuccessScans)
			return params, err != nil || params != nil, err
		},
		fmt.Sprintf("canceled waiting for scan (%d required) for product %s in folder %s",
			requiredSuccessScans, productCodename, cloneTargetDir),
		fmt.Sprintf("scan did not complete (%d required) for product %s in folder %s within %s",
			requiredSuccessScans, productCodename, cloneTargetDir, maxWait),
	)
}

// findTerminalScanParams returns the first non-Success terminal $/snyk.scan notification so
// Pass 1 failures fail fast without waiting for Pass 2, or the Nth Success notification once
// requiredSuccessScans have arrived.
func findTerminalScanParams(
	jsonRPCRecorder notificationFinder,
	expectedFolderKey types.FilePath,
	productCodename string,
	requiredSuccessScans int,
) (*types.SnykScanParams, error) {
	notifications := jsonRPCRecorder.FindNotificationsByMethod("$/snyk.scan")
	successCount := 0
	for _, n := range notifications {
		var scanParams types.SnykScanParams
		if err := n.UnmarshalParams(&scanParams); err != nil {
			return nil, fmt.Errorf("failed to unmarshal $/snyk.scan params (raw=%s): %w", n.ParamString(), err)
		}
		if scanParams.Product != productCodename ||
			types.PathKey(scanParams.FolderPath) != expectedFolderKey ||
			scanParams.Status == types.InProgress {
			continue
		}
		if scanParams.Status != types.Success {
			return &scanParams, nil
		}
		successCount++
		if successCount >= requiredSuccessScans {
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
		if params.PresentableError != nil {
			errMsg := params.PresentableError.ErrorMessage
			if isTransientScanError(errMsg) {
				return fmt.Errorf("%w: transient API error during %s scan in %s: %s",
					errTransientScan, params.Product, params.FolderPath, errMsg)
			}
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

func isTargetProductDiagnostic(diagnostic types.Diagnostic, p product.Product) bool {
	diagnosticCode, ok := diagnostic.Code.(string)
	if ok && diagnosticCode == "Snyk Error" {
		return false
	}
	return diagnostic.Source == string(p)
}

func getPublishedDiagnosticsForFolder(
	recorder notificationFinder,
	p product.Product,
	folderPath types.FilePath,
) (issues []types.ScanIssue, receivedForFolder bool, err error) {
	// A publishDiagnostics notification replaces, not adds to, the previously published
	// diagnostics for its URI (LSP spec) — only the latest notification per URI counts.
	latestByURI := make(map[sglsp.DocumentURI]types.PublishDiagnosticsParams)
	// Track whether a URI ever carried target-product diagnostics so empty clears
	// count for direct clears or target-product clears, and partial clears (e.g.
	// [OSS, Code] -> [OSS]) still count as receivedForFolder for Code.
	uriHasTarget := make(map[sglsp.DocumentURI]bool)

	notifications := recorder.FindNotificationsByMethod("textDocument/publishDiagnostics")
	for _, n := range notifications {
		diagnosticsParams := types.PublishDiagnosticsParams{}
		if unmarshalErr := n.UnmarshalParams(&diagnosticsParams); unmarshalErr != nil {
			return nil, false, fmt.Errorf("failed to unmarshal textDocument/publishDiagnostics params (raw=%s): %w", n.ParamString(), unmarshalErr)
		}
		latestByURI[diagnosticsParams.URI] = diagnosticsParams
		for _, diagnostic := range diagnosticsParams.Diagnostics {
			if isTargetProductDiagnostic(diagnostic, p) {
				uriHasTarget[diagnosticsParams.URI] = true
			} else if _, seen := uriHasTarget[diagnosticsParams.URI]; !seen {
				uriHasTarget[diagnosticsParams.URI] = false
			}
		}
	}

	for docURI, diagnosticsParams := range latestByURI {
		if !uri.FolderContains(folderPath, uri.PathFromUri(docURI)) {
			continue
		}
		hasTarget, sawNonEmpty := uriHasTarget[docURI]
		if hasTarget || (len(diagnosticsParams.Diagnostics) == 0 && !sawNonEmpty) {
			receivedForFolder = true
		}
		for _, diagnostic := range diagnosticsParams.Diagnostics {
			if !isTargetProductDiagnostic(diagnostic, p) {
				continue
			}
			issues = append(issues, diagnostic.Data)
		}
	}
	return issues, receivedForFolder, nil
}

func getIssueListFromPublishDiagnosticsNotification(t *testing.T, jsonRPCRecorder notificationFinder, p product.Product, folderPath types.FilePath) []types.ScanIssue {
	t.Helper()
	issues, _, err := getPublishedDiagnosticsForFolder(jsonRPCRecorder, p, folderPath)
	require.NoError(t, err)
	return issues
}

// deltaDiagnosticsDrainTimeout bounds waiting for in-flight publishDiagnostics notifications
// to be recorded after $/snyk.scan arrives, since jrpc2.Client.accept dispatches incoming
// frames from per-message goroutines that race on c.mu, allowing out-of-order recording.
const deltaDiagnosticsDrainTimeout = 10 * time.Second

func waitForDeltaDiagnostics(
	ctx context.Context,
	jsonRPCRecorder notificationFinder,
	p product.Product,
	folderPath types.FilePath,
	maxWait time.Duration,
	check func(issues []types.ScanIssue, receivedForFolder bool) string,
) error {
	var lastFailure string
	var evalErr error
	cancelMsg := fmt.Sprintf("canceled waiting for delta diagnostics for %s in %s", p, folderPath)
	timeoutMsg := fmt.Sprintf("delta diagnostics condition not satisfied for %s in %s within %s", p, folderPath, maxWait)

	_, err := pollUntil(
		ctx,
		maxWait,
		func() (struct{}, bool, error) {
			issues, receivedForFolder, diagErr := getPublishedDiagnosticsForFolder(jsonRPCRecorder, p, folderPath)
			if diagErr != nil {
				evalErr = diagErr
				return struct{}{}, true, diagErr
			}
			failureMsg := check(issues, receivedForFolder)
			if failureMsg == "" {
				return struct{}{}, true, nil
			}
			lastFailure = failureMsg
			return struct{}{}, false, nil
		},
		cancelMsg,
		timeoutMsg,
	)
	if err == nil || evalErr != nil {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		return fmt.Errorf("%s (last failure: %s): %w", cancelMsg, lastFailure, ctxErr)
	}
	return fmt.Errorf("%s: %s", timeoutMsg, lastFailure)
}

// assertDeltaNewIssuesInFile waits for delta-enriched diagnostics to drain and asserts that
// all remaining issues are marked IsNew and reported only for the expected file path.
func assertDeltaNewIssuesInFile(t *testing.T, jsonRPCRecorder notificationFinder, p product.Product, folderPath types.FilePath, expectedNewIssuePath string) {
	t.Helper()
	expectedPath := filepath.Clean(expectedNewIssuePath)
	err := waitForDeltaDiagnostics(t.Context(), jsonRPCRecorder, p, folderPath, deltaDiagnosticsDrainTimeout, func(currentIssues []types.ScanIssue, _ bool) string {
		if msg := deltaNewIssuesFailureMessage(currentIssues); msg != "" {
			return msg
		}
		for _, issue := range currentIssues {
			gotPath := filepath.Clean(string(issue.FilePath))
			if gotPath != expectedPath {
				return fmt.Sprintf("expected new issue filepath %q, got %q", expectedPath, gotPath)
			}
		}
		return ""
	})
	require.NoError(t, err)
}

func deltaNewIssuesFailureMessage(issues []types.ScanIssue) string {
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
		return "stale diagnostics with IsNew=false still present alongside IsNew=true issues"
	}
	return ""
}

// assertDeltaNoNewIssues waits for cleared diagnostics; requiring receivedForFolder assumes Pass 1 published baseline diagnostics for folderPath that Pass 2 cleared.
func assertDeltaNoNewIssues(t *testing.T, jsonRPCRecorder notificationFinder, p product.Product, folderPath types.FilePath) {
	t.Helper()
	err := waitForDeltaDiagnostics(t.Context(), jsonRPCRecorder, p, folderPath, deltaDiagnosticsDrainTimeout, func(issueList []types.ScanIssue, receivedForFolder bool) string {
		if !receivedForFolder {
			return "no diagnostics received for folder yet"
		}
		if len(issueList) != 0 {
			return fmt.Sprintf("expected no issues for delta with no new change, got %d", len(issueList))
		}
		return ""
	})
	require.NoError(t, err)
}
