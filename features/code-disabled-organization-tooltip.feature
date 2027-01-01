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

  # maps: FRG-566-M2
  Scenario: The tooltip reports chosen in settings when falling back to a global organization chosen in settings
    Given a running language server
    And the editor sends the initialize request
    And the global organization "acme-org" was chosen in settings
    And the workspace folder has no folder-specific organization
    And Snyk Code is not enabled for that organization
    When the editor asks for the issue tree view
    Then the Code node tooltip starts with "Code Security is disabled for your Snyk organization (acme-org, chosen in settings)"

  # maps: FRG-566-M1
  Scenario: The tooltip reports auto-selected when falling back to the account default global organization
    Given a running language server
    And the editor sends the initialize request
    And the account default organization is "acme-org"
    And the workspace folder has auto-selection turned off without a folder organization
    And Snyk Code is not enabled for that organization
    When the editor asks for the issue tree view
    Then the Code node tooltip starts with "Code Security is disabled for your Snyk organization (acme-org, auto-selected)"

  # maps: FRG-566-M3
  Scenario: The tooltip labels an organization that is only known by its ID
    Given a running language server
    And the editor sends the initialize request
    And the workspace folder's organization "6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b" was auto-selected
    And Snyk Code is not enabled for that organization
    When the editor asks for the issue tree view
    Then the Code node tooltip starts with "Code Security is disabled for your Snyk organization (ID 6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b, auto-selected)"
