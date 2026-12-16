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
	"sync/atomic"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/workflow"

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

func Test_UnitTest_MakesNoAPIRequestsDuringInit(t *testing.T) {
	var requestCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("SNYK_API", srv.URL)
	t.Setenv("SNYK_TOKEN", "00000000-0000-0000-0000-000000000002")
	t.Setenv("SNYK_OAUTH_TOKEN", "test-oauth-bearer-token")
	t.Setenv(auth.CONFIG_KEY_OAUTH_TOKEN, `{"access_token":"test-oauth-access-token","token_type":"Bearer"}`)
	t.Setenv(configKeyMachineIdentityStorage, "test-machine-identity")

	eng := UnitTest(t)
	assert.Equal(t, int32(0), requestCount.Load(), "UnitTest should not make any API requests during initialization")
	conf := eng.GetConfiguration()
	assert.Empty(t, conf.GetString(configuration.AUTHENTICATION_BEARER_TOKEN))
	assert.Empty(t, conf.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
	assert.Empty(t, conf.GetString(configKeyMachineIdentityStorage))

	minEng, err := NewMinimalEngine()
	require.NoError(t, err)
	assert.Equal(t, int32(0), requestCount.Load(), "NewMinimalEngine should not make any API requests during initialization")
	minConf := minEng.GetConfiguration()
	assert.Empty(t, minConf.GetString(configuration.AUTHENTICATION_BEARER_TOKEN))
	assert.Empty(t, minConf.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
	assert.Empty(t, minConf.GetString(configKeyMachineIdentityStorage))
}
