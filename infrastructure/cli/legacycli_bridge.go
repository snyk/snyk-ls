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
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/pflag"
	"github.com/subosito/gotenv"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/internal/types"
)

// LegacyCLIWorkflowID identifies the legacy TypeScript CLI workflow that
// cli-extension-os-flows and cli-extension-dep-graph invoke for SCA resolution.
var LegacyCLIWorkflowID = workflow.NewWorkflowIdentifier("legacycli") //nolint:gochecknoglobals // effectively a package-level constant — immutable after init

// RegisterLegacyCLIBridge registers a "legacycli" workflow that shells out to the
// Snyk CLI binary via executor. Standalone LS needs this bridge because the
// embedded TypeScript CLI workflow is only registered when the language server
// runs inside the Snyk CLI (extension mode). Without it, ostest/unified OSS
// scans fail with `workflow 'flw://legacycli' not found`.
func RegisterLegacyCLIBridge(engine workflow.Engine, executor Executor) error {
	if executor == nil {
		return fmt.Errorf("legacycli bridge requires a non-nil executor")
	}

	flagSet := pflag.NewFlagSet("legacycli", pflag.ContinueOnError)
	flagSet.StringSlice(configuration.RAW_CMD_ARGS, nil, "Command line arguments for the legacy CLI.")
	flagSet.Bool(configuration.WORKFLOW_USE_STDIO, false, "Use StdIn and StdOut")
	flagSet.String(configuration.WORKING_DIRECTORY, "", "CLI working directory")

	entry, err := engine.Register(
		LegacyCLIWorkflowID,
		workflow.ConfigurationOptionsFromFlagset(flagSet),
		newLegacyCLICallback(executor),
	)
	if err != nil {
		return fmt.Errorf("register legacycli bridge: %w", err)
	}
	entry.SetVisibility(false)
	return nil
}

func newLegacyCLICallback(executor Executor) workflow.Callback {
	return func(invocation workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
		cfg := invocation.GetConfiguration()
		logger := invocation.GetEnhancedLogger().With().Str("method", "legacycliBridge").Logger()

		cliPath := types.GetGlobalString(cfg, types.SettingCliPath)
		if cliPath == "" {
			// Fall back to the engine's live config — invocation configs are clones
			// and may not carry user-global defaults for SettingCliPath.
			cliPath = types.GetGlobalString(invocation.GetEngine().GetConfiguration(), types.SettingCliPath)
		}
		if cliPath == "" {
			return nil, fmt.Errorf("legacycli bridge: CLI path is not configured")
		}

		args := cfg.GetStringSlice(configuration.RAW_CMD_ARGS)
		cmd := append([]string{cliPath}, args...)
		workingDir := types.FilePath(cfg.GetString(configuration.WORKING_DIRECTORY))
		env := subprocessEnvFromConfig(cfg)

		logger.Debug().
			Strs("cmd", cmd).
			Str("workingDir", string(workingDir)).
			Msg("invoking CLI binary for legacycli workflow")

		output, err := executor.Execute(context.Background(), cmd, workingDir, env)
		data := workflow.NewData(
			workflow.NewTypeIdentifier(LegacyCLIWorkflowID, "stdout"),
			legacyCLIContentType(args),
			output,
		)
		// Return payload together with the error so callers such as
		// ExtractLegacyCLIError can parse JSON / exit codes from stdout.
		return []workflow.Data{data}, err
	}
}

func subprocessEnvFromConfig(cfg configuration.Configuration) gotenv.Env {
	raw := cfg.GetStringSlice(configuration.SUBPROCESS_ENVIRONMENT)
	if len(raw) == 0 {
		return nil
	}
	env := make(gotenv.Env, len(raw))
	for _, kv := range raw {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		env[k] = v
	}
	if len(env) == 0 {
		return nil
	}
	return env
}

func legacyCLIContentType(args []string) string {
	if slices.Contains(args, "--json") {
		return "application/json; schema=legacy-cli"
	}
	if slices.Contains(args, "--sarif") {
		return "application/json"
	}
	return "text/plain"
}
