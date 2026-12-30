package analytics

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pact-foundation/pact-go/dsl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration/configresolver"
	"github.com/snyk/go-application-framework/pkg/instrumentation"
	"github.com/snyk/go-application-framework/pkg/local_workflows/json_schemas"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/utils"

	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/internal/testsupport"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
)

func TestAnalyticsProviderPactV2(t *testing.T) {
	testsupport.NotOnWindows(t, "we don't have a pact cli")
	engine, tokenService := testutil.IntegTestWithEngine(t)

	pact := &dsl.Pact{
		Consumer: "snyk-ls",
		Provider: "AnalyticsProvider",
		LogDir:   "logs",
		PactDir:  "./pacts",
		LogLevel: "DEBUG",
	}

	defer pact.Teardown()

	pact.Setup(true)
	base := fmt.Sprintf("http://localhost:%d", pact.Server.Port)
	orgUUID := "54125374-3f93-402e-b693-e0724794d71f"
	expectedBody := testGetAnalyticsV2Payload(t, engine)
	v2InstrumentationData := utils.ValueOf(json.Marshal(expectedBody))

	var test = func() (err error) {
		//prepare
		tokenService.SetToken(engine.GetConfiguration(), "token")
		config.SetOrganization(engine.GetConfiguration(), orgUUID)
		config.UpdateApiEndpointsOnConfig(engine.GetConfiguration(), base)

		// invoke function under test
		err = SendAnalyticsToAPI(engine, engine.GetConfiguration().GetString(configresolver.UserGlobalKey(types.SettingDeviceId)), orgUUID, v2InstrumentationData)
		assert.NoError(t, err)

		return nil
	}

	pact.
		AddInteraction().
		Given("Analytics data is ready").
		UponReceiving("A request to create analytics data").
		WithRequest(dsl.Request{
			Method: "POST",
			Path:   dsl.String("/hidden/orgs/" + orgUUID + "/analytics"),
			Body:   withSenderPlatformFields(t, expectedBody),
		}).
		WillRespondWith(dsl.Response{
			Status:  201,
			Headers: dsl.MapMatcher{"Content-Type": dsl.Term("application/json", `^application\/json$`)},
			Body:    map[string]interface{}{},
		})

	addFeatureFlagEvaluationInteraction(pact, orgUUID)

	// Verify runs the current test case against a Mock Service.
	if err := pact.Verify(test); err != nil {
		t.Fatalf("Error on Verify: %v", err)
	}
}

func TestAnalyticsPluginInstalled(t *testing.T) {
	testsupport.NotOnWindows(t, "we don't have a pact cli")
	engine, tokenService := testutil.IntegTestWithEngine(t)

	pact := &dsl.Pact{
		Consumer: "snyk-ls",
		Provider: "AnalyticsProvider",
		LogDir:   "logs",
		PactDir:  "./pacts",
		LogLevel: "DEBUG",
	}

	defer pact.Teardown()

	pact.Setup(true)
	base := fmt.Sprintf("http://localhost:%d", pact.Server.Port)
	orgUUID := "54125374-3f93-402e-b693-e0724794d71f"
	v2Object, expectedOutputData := testGetAnalyticsEventParam(t, engine)
	inputData := utils.ValueOf(json.Marshal(v2Object))

	conf := engine.GetConfiguration()
	var test = func() (err error) {
		//prepare
		tokenService.SetToken(conf, "token")
		config.SetOrganization(conf, orgUUID)
		config.UpdateApiEndpointsOnConfig(conf, base)

		// invoke function under test
		err = SendAnalyticsToAPI(engine, conf.GetString(configresolver.UserGlobalKey(types.SettingDeviceId)), orgUUID, inputData)
		assert.NoError(t, err)

		return nil
	}

	pact.
		AddInteraction().
		Given("Analytics data is ready").
		UponReceiving("An AnalyticsEventParam json payload").
		WithRequest(dsl.Request{
			Method: "POST",
			Path:   dsl.String("/hidden/orgs/" + orgUUID + "/analytics"),
			Body:   withSenderPlatformFields(t, expectedOutputData),
		}).
		WillRespondWith(dsl.Response{
			Status:  201,
			Headers: dsl.MapMatcher{"Content-Type": dsl.Term("application/json", `^application\/json$`)},
			Body:    map[string]interface{}{},
		})

	addFeatureFlagEvaluationInteraction(pact, orgUUID)

	// Verify runs the current test case against a Mock Service.
	if err := pact.Verify(test); err != nil {
		t.Fatalf("Error on Verify: %v", err)
	}
}

func addFeatureFlagEvaluationInteraction(pact *dsl.Pact, orgUUID string) {
	pact.
		AddInteraction().
		Given("Analytics data is ready").
		UponReceiving("A request to evaluate feature flags").
		WithRequest(dsl.Request{
			Method: "POST",
			Path:   dsl.String("/hidden/orgs/" + orgUUID + "/feature_flags/evaluation"),
			Query:  dsl.MapMatcher{"version": dsl.String("2024-10-15")},
			Body: map[string]any{
				"data": map[string]any{
					"type":       "feature_flags_evaluation",
					"attributes": dsl.Like(map[string]any{"flags": dsl.EachLike("flag", 1)}),
				},
			},
		}).
		WillRespondWith(dsl.Response{
			Status:  200,
			Headers: dsl.MapMatcher{"Content-Type": dsl.String("application/vnd.api+json")},
			Body: map[string]any{
				"data": map[string]any{
					"type":       "feature_flags_evaluation",
					"attributes": map[string]any{"flags": []any{}},
				},
			},
		})
}

// withSenderPlatformFields adds the runtime.platform fields that the analytics sender fills in before posting.
// osname depends on the host, so only its shape is matched.
func withSenderPlatformFields(t *testing.T, body any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	var expected map[string]any
	require.NoError(t, json.Unmarshal(raw, &expected))

	platform := childObject(t, childObject(t, childObject(t, childObject(t, expected, "data"), "attributes"), "runtime"), "platform")
	platform["configuration"] = map[string]any{
		"extra_ca_certs":           dsl.Like(false),
		"fips":                     dsl.Like(false),
		"insecure_https":           dsl.Like(false),
		"network_request_attempts": dsl.Like(1),
		"profile":                  dsl.Like(false),
		"proxy":                    dsl.Like(false),
	}
	platform["osname"] = dsl.Term("Ubuntu 24.04 LTS", ".+")
	return expected
}

// childObject fails the test instead of panicking when the body has no object under key.
func childObject(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	child, ok := parent[key].(map[string]any)
	require.Truef(t, ok, "expected %q to be a JSON object", key)
	return child
}

func testGetAnalyticsEventParam(t *testing.T, engine workflow.Engine) (types.AnalyticsEventParam, any) {
	t.Helper()

	now := time.Now()
	event := types.AnalyticsEventParam{
		InteractionType: "plugin installed",
		Category:        []string{"install"},
		Status:          string(analytics.Success),
		TimestampMs:     now.UnixMilli(),
		TargetId:        "pkg:github/package-url/purl-spec@244fd47e07d1004f0aed9c",
		InteractionUUID: uuid.NewString(),
	}

	ic := testPopulateICWithStdValues(t, engine, event.InteractionUUID)
	ic.SetInteractionType(event.InteractionType)
	ic.SetCategory(event.Category)
	ic.SetTimestamp(now)

	v2InstrumentationObject, _ := analytics.GetV2InstrumentationObject(ic)

	return event, v2InstrumentationObject
}

func testGetAnalyticsV2Payload(t *testing.T, engine workflow.Engine) any {
	t.Helper()
	ic := testPopulateICWithStdValues(t, engine, "00000000-0000-0000-0000-000000000000")

	summary := createTestSummary()
	ic.SetTestSummary(summary)
	ic.SetInteractionType("Scan done")
	ic.SetCategory([]string{"oss", "test"})
	ic.SetDuration(10 * time.Millisecond)

	actualV2InstrumentationObject, _ := analytics.GetV2InstrumentationObject(ic)

	return actualV2InstrumentationObject
}

func testPopulateICWithStdValues(t *testing.T, engine workflow.Engine, interactionUUID string) analytics.InstrumentationCollector {
	t.Helper()
	engineConfig := engine.GetConfiguration()
	ic := analytics.NewInstrumentationCollector()

	ua := networking.UserAgent(networking.UaWithConfig(engineConfig), networking.UaWithApplication("snyk-ls", config.Version))
	ic.SetUserAgent(ua)

	iid := instrumentation.AssembleUrnFromUUID(interactionUUID)
	ic.SetInteractionId(iid)
	ic.SetTimestamp(time.Now())
	ic.SetStage("dev")
	ic.SetStatus("success") //or get result status from scan
	ic.SetInteractionId(iid)
	ic.SetTargetId("pkg:github/package-url/purl-spec@244fd47e07d1004f0aed9c")
	ic.AddExtension("device_id", engine.GetConfiguration().GetString(configresolver.UserGlobalKey(types.SettingDeviceId)))
	ic.SetType("analytics")
	return ic
}

func createTestSummary() json_schemas.TestSummary {
	testSummary := json_schemas.TestSummary{
		Results: []json_schemas.TestSummaryResult{{
			Severity: "critical",
			Total:    2,
			Open:     0,
			Ignored:  0,
		}, {
			Severity: "high",
			Total:    3,
			Open:     0,
			Ignored:  0,
		}, {
			Severity: "medium",
			Total:    4,
			Open:     0,
			Ignored:  0,
		}, {
			Severity: "low",
			Total:    5,
			Open:     0,
			Ignored:  0,
		}},
		Type: string("oss"),
	}
	return testSummary
}
