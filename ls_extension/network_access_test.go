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

package ls_extension

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/app"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/internal/testutil"
)

func Test_ExtensionMode_AuthorizedHttpClientSeesTokenWrittenAfterStartup(t *testing.T) {
	testutil.UnitTest(t)
	receivedAuthorization := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuthorization <- r.Header.Get("Authorization")
	}))
	defer server.Close()

	engine := app.CreateAppEngineWithOptions()
	flags := pflag.NewFlagSet("probe", pflag.ContinueOnError)
	flags.Bool("v", false, "")
	flags.String("logLevelFlag", "info", "")
	flags.String("logPathFlag", "", "")
	flags.String("formatFlag", "md", "")
	flags.String("configfile", "", "")
	probeId := workflow.NewWorkflowIdentifier("ee-4301-probe")
	_, err := engine.Register(probeId, workflow.ConfigurationOptionsFromFlagset(flags), func(invocation workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
		_, startErr := lsWorkflow(invocation, nil)
		require.NoError(t, startErr)

		invocation.GetEngine().GetConfiguration().Set(configuration.AUTHENTICATION_TOKEN, "00000000-0000-0000-0000-000000000001")
		response, requestErr := invocation.GetEngine().GetNetworkAccess().GetHttpClient().Get(server.URL)
		require.NoError(t, requestErr)
		_ = response.Body.Close()
		return nil, nil
	})
	require.NoError(t, err)
	require.NoError(t, engine.Init())
	engine.GetConfiguration().Set(configuration.AUTHENTICATION_ADDITIONAL_URLS, []string{server.URL})

	invocationConfig := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	invocationConfig.Set("v", true)
	_, err = engine.InvokeWithConfig(probeId, invocationConfig)
	require.NoError(t, err)

	select {
	case authorization := <-receivedAuthorization:
		assert.Equal(t, "token 00000000-0000-0000-0000-000000000001", authorization)
	case <-time.After(5 * time.Second):
		t.Fatal("no request received")
	}
}
