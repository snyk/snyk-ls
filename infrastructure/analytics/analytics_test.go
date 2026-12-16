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
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/internal/testutil"
)

const (
	testOrgID             = "00000000-0000-0000-0000-000000000000"
	expectedAnalyticsPath = "/hidden/orgs/" + testOrgID + "/analytics"
)

func setupBlockingAnalyticsTest(t *testing.T) (chan struct{}, func(), *httptest.Server, *httptest.Server, *atomic.Int32) {
	t.Helper()
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce, releaseOnce sync.Once
	releaseFunc := func() {
		releaseOnce.Do(func() {
			close(release)
		})
	}

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == expectedAnalyticsPath {
			enteredOnce.Do(func() {
				close(entered)
			})
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(slowSrv.Close)
	t.Cleanup(releaseFunc)

	fastHits := &atomic.Int32{}
	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == expectedAnalyticsPath {
			fastHits.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(fastSrv.Close)

	return entered, releaseFunc, slowSrv, fastSrv, fastHits
}

func Test_SendAnalyticsToAPI_DoesNotBlockOtherEngines(t *testing.T) {
	// GAF's process-global reportAnalyticsWorkflowMutex takes a write lock in
	// InitReportAnalyticsWorkflow during testutil.UnitTest, which would block concurrent
	// RLock() readers under Go's writer-priority sync.RWMutex; sequential execution required.

	entered, releaseFunc, slowSrv, fastSrv, fastHits := setupBlockingAnalyticsTest(t)

	engineA := testutil.UnitTest(t)
	config.UpdateApiEndpointsOnConfig(engineA.GetConfiguration(), slowSrv.URL)

	engineB := testutil.UnitTest(t)
	config.UpdateApiEndpointsOnConfig(engineB.GetConfiguration(), fastSrv.URL)

	payload, err := json.Marshal(NewAnalyticsEventParam("test", nil, ""))
	require.NoError(t, err)

	doneA := make(chan struct{})
	go func() {
		defer close(doneA)
		_ = SendAnalyticsToAPI(engineA, "device-id", testOrgID, payload)
	}()

	t.Cleanup(func() {
		releaseFunc()
		select {
		case <-doneA:
		case <-time.After(5 * time.Second):
		}
	})

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("engineA never started; slow HTTP handler not entered")
	}

	doneB := make(chan struct{})
	go func() {
		defer close(doneB)
		_ = SendAnalyticsToAPI(engineB, "device-id", testOrgID, payload)
	}()

	t.Cleanup(func() {
		select {
		case <-doneB:
		case <-time.After(5 * time.Second):
		}
	})

	select {
	case <-doneB:
	case <-time.After(5 * time.Second):
		t.Fatal("engineB blocked; should complete within 5s when no mutex is held")
	}

	require.Equal(t, int32(1), fastHits.Load())

	releaseFunc()

	select {
	case <-doneA:
	case <-time.After(5 * time.Second):
		t.Fatal("engineA request never completed")
	}
}

func Test_SendAnalyticsToAPI_ConcurrentCallsAreRaceFree(t *testing.T) {
	var requestCount atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == expectedAnalyticsPath {
			requestCount.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)

	engineA := testutil.UnitTest(t)
	config.UpdateApiEndpointsOnConfig(engineA.GetConfiguration(), srv.URL)

	engineB := testutil.UnitTest(t)
	config.UpdateApiEndpointsOnConfig(engineB.GetConfiguration(), srv.URL)

	payload, err := json.Marshal(NewAnalyticsEventParam("test", nil, ""))
	require.NoError(t, err)

	var wg sync.WaitGroup
	engines := []workflow.Engine{engineA, engineB}
	for range 5 {
		for _, eng := range engines {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = SendAnalyticsToAPI(eng, "device-id", testOrgID, payload)
			}()
		}
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("SendAnalyticsToAPI calls timed out; likely blocked by mutex or deadlock")
	}

	require.Equal(t, int64(10), requestCount.Load())
}
