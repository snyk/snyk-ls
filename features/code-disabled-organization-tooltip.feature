Feature: Snyk Code disabled tooltip names the organization

  When Snyk Code is not enabled for the organization the plugin resolved, the
  issue tree explains that on hover. The tooltip names that organization and
  whether it was auto-selected or chosen in settings, so a developer can tell
  when the plugin is using a different organization than the one they expected.

  # maps: FRG-566-M1
  Scenario: The tooltip names an auto-selected organization
    Given a running language server
    And the editor sends the initialize request
    And the workspace folder's organization "acme-org" was auto-selected
    And Snyk Code is not enabled for that organization
    When the editor asks for the issue tree view
    Then the Code node tooltip starts with "Code Security is disabled for your Snyk organization (acme-org, auto-selected)"

  # maps: FRG-566-M2
  Scenario: The tooltip names an organization chosen in settings
    Given a running language server
    And the editor sends the initialize request
    And the workspace folder's organization "acme-org" was chosen in settings
    And Snyk Code is not enabled for that organization
    When the editor asks for the issue tree view
    Then the Code node tooltip starts with "Code Security is disabled for your Snyk organization (acme-org, chosen in settings)"
