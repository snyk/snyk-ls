Feature: Respect organization dotSnykFileExcludesEnabled setting for Snyk Code scans

  When an organization disables local file exclusions, Snyk Code scans ignore
  .snyk and .dcignore exclusion rules while continuing to honor .gitignore
  rules. When the organization enables local file exclusions, .snyk and
  .dcignore rules exclude matching files.

  # maps: COIN-2332-M1
  Scenario: Organization disables local file exclusions so .snyk and .dcignore files are scanned
    Given a running language server
    And a workspace folder with .snyk, .dcignore, and .gitignore exclusion rules
    And the organization disables local file exclusions for the folder
    When a Snyk Code scan runs on the folder
    Then the scan includes files matched by .snyk and .dcignore
    And the scan still excludes files matched by .gitignore

  # maps: COIN-2332-M2
  Scenario: Organization enables local file exclusions so .snyk and .dcignore exclude matching files
    Given a running language server
    And a workspace folder with .snyk, .dcignore, and .gitignore exclusion rules
    And the organization enables local file exclusions for the folder
    When a Snyk Code scan runs on the folder
    Then the scan excludes files matched by .snyk, .dcignore, and .gitignore
