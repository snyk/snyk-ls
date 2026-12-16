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
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	sglsp "github.com/sourcegraph/go-lsp"
	"github.com/stretchr/testify/assert"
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
) (T, error) {
	lastValue, done, err := eval()
	if err != nil || done {
		return lastValue, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return lastValue, ctxErr
	}

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	timer := time.NewTimer(maxWait)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return lastValue, ctx.Err()
		case <-timer.C:
			return lastValue, context.DeadlineExceeded
		case <-ticker.C:
			value, tickDone, tickErr := eval()
			lastValue = value
			if tickErr != nil || tickDone {
				return lastValue, tickErr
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
	params, err := pollUntil(
		ctx,
		maxWait,
		func() (*types.SnykScanParams, bool, error) {
			params, err := findTerminalScanParams(jsonRPCRecorder, expectedFolderKey, productCodename, requiredSuccessScans)
			return params, params != nil, err
		},
	)
	if err == nil {
		return params, nil
	}
	if errors.Is(err, context.Canceled) {
		return nil, fmt.Errorf("canceled waiting for scan (%d required) for product %s in folder %s: %w",
			requiredSuccessScans, productCodename, cloneTargetDir, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("scan did not complete (%d required) for product %s in folder %s within %s: %w",
			requiredSuccessScans, productCodename, cloneTargetDir, maxWait, err)
	}
	return nil, err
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

func isTargetProductIssueDiagnostic(diagnostic types.Diagnostic, p product.Product) bool {
	return diagnostic.Code != "Snyk Error" && diagnostic.Source == string(p)
}

func getPublishedProductIssuesForFolder(
	recorder notificationFinder,
	p product.Product,
	folderPath types.FilePath,
) ([]types.ScanIssue, error) {
	// A publishDiagnostics notification replaces, not adds to, the previously published
	// diagnostics for its URI (LSP spec) — only the latest notification per URI counts.
	latestByURI := make(map[sglsp.DocumentURI]types.PublishDiagnosticsParams)

	notifications := recorder.FindNotificationsByMethod("textDocument/publishDiagnostics")
	for _, n := range notifications {
		diagnosticsParams := types.PublishDiagnosticsParams{}
		if err := n.UnmarshalParams(&diagnosticsParams); err != nil {
			return nil, fmt.Errorf("failed to unmarshal textDocument/publishDiagnostics params (raw=%s): %w", n.ParamString(), err)
		}
		latestByURI[diagnosticsParams.URI] = diagnosticsParams
	}

	var issues []types.ScanIssue
	for _, docURI := range slices.Sorted(maps.Keys(latestByURI)) {
		if !uri.FolderContains(folderPath, uri.PathFromUri(docURI)) {
			continue
		}
		diagnosticsParams := latestByURI[docURI]
		for _, diagnostic := range diagnosticsParams.Diagnostics {
			if !isTargetProductIssueDiagnostic(diagnostic, p) {
				continue
			}
			issues = append(issues, diagnostic.Data)
		}
	}
	return issues, nil
}

// assert.NoError is intentional (not require.NoError): require.Eventually runs this on a child goroutine where t.FailNow() is unsafe.
func getIssueListFromPublishDiagnosticsNotification(t *testing.T, jsonRPCRecorder notificationFinder, p product.Product, folderPath types.FilePath) []types.ScanIssue {
	t.Helper()
	issues, err := getPublishedProductIssuesForFolder(jsonRPCRecorder, p, folderPath)
	if !assert.NoError(t, err) {
		return nil
	}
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
	check func(issues []types.ScanIssue) string,
) error {
	lastFailure, err := pollUntil(
		ctx,
		maxWait,
		func() (string, bool, error) {
			issues, diagErr := getPublishedProductIssuesForFolder(jsonRPCRecorder, p, folderPath)
			if diagErr != nil {
				return "", false, diagErr
			}
			failureMsg := check(issues)
			return failureMsg, failureMsg == "", nil
		},
	)
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("canceled waiting for delta diagnostics for %s in %s (last failure: %s): %w", p, folderPath, lastFailure, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("delta diagnostics condition not satisfied for %s in %s within %s: %s: %w", p, folderPath, maxWait, lastFailure, err)
	}
	return err
}

// assertDeltaNewIssuesInFile waits for delta-enriched diagnostics to drain and asserts that
// all remaining issues are marked IsNew and reported only for the expected file path.
func assertDeltaNewIssuesInFile(t *testing.T, jsonRPCRecorder notificationFinder, p product.Product, folderPath types.FilePath, expectedNewIssuePath string) {
	t.Helper()
	err := waitForDeltaDiagnostics(t.Context(), jsonRPCRecorder, p, folderPath, deltaDiagnosticsDrainTimeout, func(currentIssues []types.ScanIssue) string {
		return deltaNewIssuesFailureMessage(currentIssues, expectedNewIssuePath)
	})
	require.NoError(t, err)
}

func deltaNewIssuesFailureMessage(issues []types.ScanIssue, expectedPath string) string {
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
	cleanExpected := filepath.Clean(expectedPath)
	for _, issue := range issues {
		gotPath := filepath.Clean(string(issue.FilePath))
		if gotPath != cleanExpected {
			return fmt.Sprintf("expected new issue filepath %q, got %q", cleanExpected, gotPath)
		}
	}
	return ""
}

// assertDeltaNoNewIssues waits for published diagnostics for p in folderPath to be empty.
// Accepting zero publishDiagnostics notifications is required when Pass 1 finds zero issues
// (such as JavaGoof), while baseline-vuln fixtures wait for Pass 2 clears to drain. Note
// that a negative notification-only check cannot catch a Pass 2 diagnostic still in flight
// behind $/snyk.scan #2.
func assertDeltaNoNewIssues(t *testing.T, jsonRPCRecorder notificationFinder, p product.Product, folderPath types.FilePath) {
	t.Helper()
	err := waitForDeltaDiagnostics(t.Context(), jsonRPCRecorder, p, folderPath, deltaDiagnosticsDrainTimeout, func(issueList []types.ScanIssue) string {
		if len(issueList) != 0 {
			return fmt.Sprintf("expected no issues for delta with no new change, got %d", len(issueList))
		}
		return ""
	})
	require.NoError(t, err)
}
