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

package cli

import (
	"errors"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/subosito/gotenv"

	"github.com/snyk/snyk-ls/infrastructure/cli/mock_cli"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
)

func TestRegisterLegacyCLIBridge_NilExecutor(t *testing.T) {
	engine := testutil.UnitTest(t)
	err := RegisterLegacyCLIBridge(engine, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non-nil executor")
}

func TestRegisterLegacyCLIBridge_InvokesExecutorWithCLIPathAndArgs(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	mockExec := mock_cli.NewMockExecutor(ctrl)

	cliPath := "/usr/local/bin/snyk"
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliPath), cliPath)

	require.NoError(t, RegisterLegacyCLIBridge(engine, mockExec))

	expectedArgs := []string{"test", "--json", "--print-graph"}
	workingDir := types.FilePath("/tmp/project")
	expectedOutput := []byte(`{"ok":true}`)

	mockExec.EXPECT().
		Execute(gomock.Any(), append([]string{cliPath}, expectedArgs...), workingDir, gotenv.Env(nil)).
		Return(expectedOutput, nil)

	cfg := engine.GetConfiguration().Clone()
	cfg.Set(configuration.RAW_CMD_ARGS, expectedArgs)
	cfg.Set(configuration.WORKING_DIRECTORY, string(workingDir))

	data, err := engine.InvokeWithConfig(LegacyCLIWorkflowID, cfg)
	require.NoError(t, err)
	require.Len(t, data, 1)
	assert.Equal(t, expectedOutput, data[0].GetPayload())
	assert.Equal(t, "application/json; schema=legacy-cli", data[0].GetContentType())
}

func TestRegisterLegacyCLIBridge_PassesSubprocessEnvironment(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	mockExec := mock_cli.NewMockExecutor(ctrl)

	cliPath := "/bin/snyk"
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliPath), cliPath)
	require.NoError(t, RegisterLegacyCLIBridge(engine, mockExec))

	mockExec.EXPECT().
		Execute(gomock.Any(), []string{cliPath, "version"}, types.FilePath(""), gotenv.Env{"FOO": "bar", "BAZ": "qux"}).
		Return([]byte("1.0.0"), nil)

	cfg := engine.GetConfiguration().Clone()
	cfg.Set(configuration.RAW_CMD_ARGS, []string{"version"})
	cfg.Set(configuration.SUBPROCESS_ENVIRONMENT, []string{"FOO=bar", "BAZ=qux"})

	_, err := engine.InvokeWithConfig(LegacyCLIWorkflowID, cfg)
	require.NoError(t, err)
}

func TestRegisterLegacyCLIBridge_ReturnsPayloadWithError(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	mockExec := mock_cli.NewMockExecutor(ctrl)

	cliPath := "/bin/snyk"
	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliPath), cliPath)
	require.NoError(t, RegisterLegacyCLIBridge(engine, mockExec))

	execErr := errors.New("cli exited with code 3")
	output := []byte(`{"error":"no project"}`)
	mockExec.EXPECT().
		Execute(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(output, execErr)

	cfg := engine.GetConfiguration().Clone()
	cfg.Set(configuration.RAW_CMD_ARGS, []string{"test", "--json"})

	data, err := engine.InvokeWithConfig(LegacyCLIWorkflowID, cfg)
	require.ErrorIs(t, err, execErr)
	require.Len(t, data, 1)
	assert.Equal(t, output, data[0].GetPayload())
}

func TestRegisterLegacyCLIBridge_ErrorsWhenCLIPathMissing(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	mockExec := mock_cli.NewMockExecutor(ctrl)

	engine.GetConfiguration().Set(configresolver.UserGlobalKey(types.SettingCliPath), "")
	require.NoError(t, RegisterLegacyCLIBridge(engine, mockExec))

	cfg := engine.GetConfiguration().Clone()
	cfg.Set(configuration.RAW_CMD_ARGS, []string{"test"})

	_, err := engine.InvokeWithConfig(LegacyCLIWorkflowID, cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CLI path is not configured")
}

func TestLegacyCLIContentType(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "json", args: []string{"test", "--json"}, want: "application/json; schema=legacy-cli"},
		{name: "sarif", args: []string{"code", "test", "--sarif"}, want: "application/json"},
		{name: "plain", args: []string{"version"}, want: "text/plain"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, legacyCLIContentType(tc.args))
		})
	}
}

func TestRegisterLegacyCLIBridge_IsHidden(t *testing.T) {
	engine := testutil.UnitTest(t)
	ctrl := gomock.NewController(t)
	mockExec := mock_cli.NewMockExecutor(ctrl)

	require.NoError(t, RegisterLegacyCLIBridge(engine, mockExec))
	entry, ok := engine.GetWorkflow(LegacyCLIWorkflowID)
	require.True(t, ok)
	assert.False(t, entry.IsVisible())
}
