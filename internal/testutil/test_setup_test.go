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

package testutil

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/types"
)

// A unit test that reaches the real API passes or fails according to the
// credentials the host or its proxy happens to supply. Both keys matter:
// production code compares them to decide whether authentication redirected
// the user elsewhere, so leaving either at the real endpoint reopens the hole.
func Test_UnitTest_DoesNotPointAtTheRealAPI(t *testing.T) {
	conf := UnitTest(t).GetConfiguration()

	assert.NotEqual(t, types.DefaultSnykApiUrl, conf.GetString(configuration.API_URL))
	assert.NotEqual(t, types.DefaultSnykApiUrl, types.GetGlobalString(conf, types.SettingApiEndpoint))
}

func Test_MockAndCaptureWorkflowInvocation_LateSendAfterCleanup_DoesNotPanic(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockEngine := mocks.NewMockEngine(ctrl)

	workflowID := workflow.NewWorkflowIdentifier("test-late-send-workflow")
	engineConfig := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	var lateInvoke func()

	t.Run("subtest", func(t *testing.T) {
		_ = MockAndCaptureWorkflowInvocation(t, mockEngine, workflowID, 1)
		lateInvoke = func() {
			_, _ = mockEngine.InvokeWithInputAndConfig(workflowID, []workflow.Data{}, engineConfig)
		}
	})

	require.NotPanics(t, lateInvoke, "a late analytics send arriving after MockAndCaptureWorkflowInvocation's cleanup must not panic the whole test process")
}

func Test_EngineHelpers_IsolationAndEnvBinding(t *testing.T) {
	var mu sync.Mutex
	var recorded []string
	takeRequests := func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := recorded
		recorded = nil
		return got
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		recorded = append(recorded, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	const (
		ambientToken     = "00000000-0000-0000-0000-000000000002"
		ambientOrg       = "00000000-0000-0000-0000-000000000003"
		ambientBearer    = "test-oauth-bearer-token"
		ambientOAuthJSON = `{"access_token":"test-oauth-access-token","token_type":"Bearer"}`
		ambientMachineID = "test-machine-identity"
		machineIDKey     = "INTERNAL_MACHINE_IDENTITY_STORAGE"
	)
	ambientExtraEnv := map[string]string{
		"ORG":                       ambientOrg,
		"SNYK_CFG_ORG":              ambientOrg,
		"SNYK_OAUTH_TOKEN":          ambientBearer,
		auth.CONFIG_KEY_OAUTH_TOKEN: ambientOAuthJSON,
		machineIDKey:                ambientMachineID,
		strings.ToUpper(configKeyContributorsEnabled): "true",
	}
	builders := []struct {
		name  string
		build func(*testing.T) workflow.Engine
	}{
		{name: "UnitTest", build: UnitTest},
		{name: "NewMinimalEngine", build: func(t *testing.T) workflow.Engine {
			t.Helper()
			eng, err := NewMinimalEngine()
			require.NoError(t, err)
			return eng
		}},
	}
	t.Run("no_outbound_requests_with_ambient_api_and_token", func(t *testing.T) {
		t.Setenv("SNYK_API", srv.URL)
		t.Setenv("SNYK_TOKEN", ambientToken)
		for k := range ambientExtraEnv {
			t.Setenv(k, "")
			require.NoError(t, os.Unsetenv(k))
		}
		t.Run("env_bound_baseline", func(t *testing.T) {
			takeRequests()
			conf := initStandaloneTestPreEngine(t, []string{}, newEnvBoundPreConf()).GetConfiguration()
			assert.Equal(t, srv.URL, conf.GetString(configuration.API_URL))
			assert.Equal(t, ambientToken, conf.GetString(configuration.AUTHENTICATION_TOKEN))
			assert.Contains(t, takeRequests(), "GET /rest/self")
		})
		for _, tc := range builders {
			t.Run(tc.name, func(t *testing.T) {
				takeRequests()
				_ = tc.build(t)
				assert.Empty(t, takeRequests())
			})
		}
		t.Run("contributors_disabled_without_loopback_redirect", func(t *testing.T) {
			takeRequests()
			preConf := newIsolatedPreConf()
			preConf.Set(configuration.API_URL, srv.URL)
			eng := initStandaloneTestPreEngine(t, []string{}, preConf)
			assert.Equal(t, srv.URL, eng.GetConfiguration().GetString(configuration.API_URL))
			assert.Empty(t, takeRequests())
		})
	})
	t.Run("with_all_ambient_env_vars", func(t *testing.T) {
		t.Setenv("SNYK_API", srv.URL)
		t.Setenv("SNYK_TOKEN", ambientToken)
		for k, v := range ambientExtraEnv {
			t.Setenv(k, v)
		}
		for _, tc := range builders {
			t.Run(tc.name+"_ignores_env", func(t *testing.T) {
				takeRequests()
				conf := tc.build(t).GetConfiguration()
				assert.Empty(t, takeRequests())
				assert.False(t, conf.GetAutomaticEnv())
				assert.Equal(t, unitTestAPIURL, conf.GetString(configuration.API_URL))
				assert.Equal(t, unitTestToken, conf.GetString(configuration.AUTHENTICATION_TOKEN))
				assert.Equal(t, unitTestOrg, conf.GetString(configuration.ORGANIZATION))
				assert.True(t, conf.IsSet(configKeyContributorsEnabled))
				assert.False(t, conf.GetBool(configKeyContributorsEnabled))
				assert.Empty(t, conf.GetString(configuration.AUTHENTICATION_BEARER_TOKEN))
				assert.Empty(t, conf.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
				assert.Empty(t, conf.GetString(machineIDKey))
			})
		}
		t.Run("live_helpers_keep_env_binding", func(t *testing.T) {
			const shardEnvVar = "SMOKE_SHARD_TEST"
			t.Setenv(testsupport.IntegTestEnvVar, "1")
			t.Setenv(testsupport.SmokeTestEnvVar, "1")
			t.Setenv(shardEnvVar, "1")
			smoke := func(t *testing.T) workflow.Engine {
				t.Helper()
				return SmokeTest(t, "", shardEnvVar)
			}
			realHTTP := func(t *testing.T) workflow.Engine {
				t.Helper()
				eng, _ := RealHTTPTestWithEngine(t)
				return eng
			}
			for _, tc := range []struct {
				name    string
				build   func(*testing.T) workflow.Engine
				wantOrg string
			}{
				{name: "RealHTTPTestWithEngine", build: realHTTP, wantOrg: unitTestOrg},
				{name: "IntegTest", build: IntegTest, wantOrg: ambientOrg},
				{name: "SmokeTest", build: smoke, wantOrg: ambientOrg},
			} {
				t.Run(tc.name, func(t *testing.T) {
					conf := tc.build(t).GetConfiguration()
					assert.True(t, conf.GetAutomaticEnv())
					assert.Equal(t, srv.URL, conf.GetString(configuration.API_URL))
					assert.Equal(t, tc.wantOrg, conf.GetString(configuration.ORGANIZATION))
					assert.Equal(t, ambientToken, conf.GetString(configuration.AUTHENTICATION_TOKEN))
					assert.Equal(t, ambientBearer, conf.GetString(configuration.AUTHENTICATION_BEARER_TOKEN))
					assert.Equal(t, ambientOAuthJSON, conf.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
					assert.Equal(t, ambientMachineID, conf.GetString(machineIDKey))
					assert.True(t, conf.GetBool(configKeyContributorsEnabled))
				})
			}
		})
	})
}
