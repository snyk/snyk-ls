/*
 * © 2026 Snyk Limited All rights reserved.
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

package analytics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
)

const (
	testOrgIDA           = "00000000-0000-0000-0000-00000000000a"
	testOrgIDB           = "00000000-0000-0000-0000-00000000000b"
	testDeviceIDA        = "device-id-a"
	testDeviceIDB        = "device-id-b"
	testInteractionType  = "test"
	analyticsWaitTimeout = 5 * time.Second
	callsPerOrg          = 5
)

type analyticsOrgHandler func(r *http.Request, rejectf func(string, ...any)) int

func setupAnalyticsTest(t *testing.T, orgHandlers map[string]analyticsOrgHandler) (workflow.Engine, workflow.Engine, []byte, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var rejections []string
	rejectf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		rejections = append(rejections, fmt.Sprintf(format, args...))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		orgID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/hidden/orgs/"), "/analytics")
		if handler, ok := orgHandlers[orgID]; ok && r.Method == http.MethodPost && r.URL.Path == "/hidden/orgs/"+orgID+"/analytics" {
			w.WriteHeader(handler(r, rejectf))
			return
		}
		rejectf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	engineA, engineB := testutil.UnitTest(t), testutil.UnitTest(t)
	config.UpdateApiEndpointsOnConfig(engineA.GetConfiguration(), srv.URL)
	config.UpdateApiEndpointsOnConfig(engineB.GetConfiguration(), srv.URL)
	payload, err := json.Marshal(NewAnalyticsEventParam(testInteractionType, nil, ""))
	require.NoError(t, err)
	return engineA, engineB, payload, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(rejections)
	}
}

func waitForChannelClose(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	if ch == nil {
		return
	}
	select {
	case <-ch:
	case <-time.After(analyticsWaitTimeout):
		t.Errorf("%s did not finish within %s", label, analyticsWaitTimeout)
	}
}

func Test_SendAnalyticsToAPI_DoesNotBlockOtherEngines(t *testing.T) {
	// GAF's process-global reportAnalyticsWorkflowMutex takes a write lock in UnitTest; sequential execution required.
	entered, releaseCh := make(chan struct{}), make(chan struct{})
	markEntered, release := sync.OnceFunc(func() { close(entered) }), sync.OnceFunc(func() { close(releaseCh) })
	var blockingHits, unblockedHits atomic.Int32
	engineA, engineB, payload, getRejections := setupAnalyticsTest(t, map[string]analyticsOrgHandler{
		testOrgIDA: func(r *http.Request, rejectf func(string, ...any)) int {
			markEntered()
			select {
			case <-releaseCh:
				blockingHits.Add(1)
				return http.StatusCreated
			case <-r.Context().Done():
				rejectf("blocking handler context canceled: %v", r.Context().Err())
				return http.StatusRequestTimeout
			}
		},
		testOrgIDB: func(*http.Request, func(string, ...any)) int { unblockedHits.Add(1); return http.StatusCreated },
	})
	var errA, errB error
	doneA := make(chan struct{})
	var doneB chan struct{}
	t.Cleanup(func() { release(); waitForChannelClose(t, doneB, "engineB"); waitForChannelClose(t, doneA, "engineA") })
	go func() { defer close(doneA); errA = SendAnalyticsToAPI(engineA, testDeviceIDA, testOrgIDA, payload) }()
	testsupport.RequireEventuallyClosed(t, entered, analyticsWaitTimeout, 10*time.Millisecond, "engineA never started within %s", analyticsWaitTimeout)
	doneB = make(chan struct{})
	go func() { defer close(doneB); errB = SendAnalyticsToAPI(engineB, testDeviceIDB, testOrgIDB, payload) }()
	testsupport.RequireEventuallyClosed(t, doneB, analyticsWaitTimeout, 10*time.Millisecond, "engineB blocked; should complete within %s", analyticsWaitTimeout)
	require.NoError(t, errB)
	require.Empty(t, getRejections())
	require.Equal(t, int32(1), unblockedHits.Load())
	select {
	case <-doneA:
		t.Fatal("engineA finished before release")
	default:
	}
	release()
	testsupport.RequireEventuallyClosed(t, doneA, analyticsWaitTimeout, 10*time.Millisecond, "engineA request never completed within %s", analyticsWaitTimeout)
	require.NoError(t, errA)
	require.Empty(t, getRejections())
	require.Equal(t, int32(1), blockingHits.Load())
}

func Test_SendAnalyticsToAPI_ConcurrentCallsAreRaceFree(t *testing.T) {
	var hitsA, hitsB atomic.Int32
	newDeviceCheckHandler := func(wantDevice string, hits *atomic.Int32) analyticsOrgHandler {
		return func(r *http.Request, rejectf func(string, ...any)) int {
			var body struct {
				Data struct {
					Attributes struct {
						Interaction struct {
							Type      string `json:"type"`
							Extension struct {
								DeviceID string `json:"device_id"`
							} `json:"extension"`
						} `json:"interaction"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				rejectf("decode request body: %v", err)
				return http.StatusBadRequest
			}
			interaction := body.Data.Attributes.Interaction
			if gotType, gotDevice := interaction.Type, interaction.Extension.DeviceID; gotType != testInteractionType || gotDevice != wantDevice {
				rejectf("interaction type=%q (want %q), device_id=%q (want %q)", gotType, testInteractionType, gotDevice, wantDevice)
				return http.StatusBadRequest
			}
			hits.Add(1)
			return http.StatusCreated
		}
	}
	engineA, engineB, payload, getRejections := setupAnalyticsTest(t, map[string]analyticsOrgHandler{
		testOrgIDA: newDeviceCheckHandler(testDeviceIDA, &hitsA),
		testOrgIDB: newDeviceCheckHandler(testDeviceIDB, &hitsB),
	})
	errs := make(chan error, 4*callsPerOrg)
	var wg sync.WaitGroup
	for range callsPerOrg {
		for _, engine := range []workflow.Engine{engineA, engineB} {
			wg.Go(func() { errs <- SendAnalyticsToAPI(engine, testDeviceIDA, testOrgIDA, payload) })
			wg.Go(func() { errs <- SendAnalyticsToAPI(engine, testDeviceIDB, testOrgIDB, payload) })
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(errs); close(done) }()
	testsupport.RequireEventuallyClosed(t, done, 2*analyticsWaitTimeout, 10*time.Millisecond, "SendAnalyticsToAPI calls timed out after %s", 2*analyticsWaitTimeout)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Empty(t, getRejections())
	require.Equal(t, int32(2*callsPerOrg), hitsA.Load())
	require.Equal(t, int32(2*callsPerOrg), hitsB.Load())
}
