/*
 * © 2024 Snyk Limited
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

package code

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	codeClient "github.com/snyk/code-client-go"
	"github.com/snyk/code-client-go/bundle"
	codeClientSarif "github.com/snyk/code-client-go/sarif"
	"github.com/snyk/code-client-go/scan"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/internal/types"
)

type FakeCodeScannerClient struct {
	UploadAndAnalyzeWasCalled bool
	LegacyUploadWasCalled     bool   // Records which of the two upload paths the scan took
	Organization              string // Captures the org the scanner was created with
	RepositoryUrl             string // Captures the repository URL the scan target carried
}

// deriveFindingId mimics the real Snyk Code backend, which computes an asset finding ID from
// the repository URL a scan ran against. The fake must do the same, or a test can never prove
// that a scan and a later ignore against the same URL agree on the finding they mean.
func deriveFindingId(repositoryUrl, ruleId string) string {
	sum := sha256.Sum256([]byte(repositoryUrl + ruleId))
	return hex.EncodeToString(sum[:])
}

const (
	DontUsePrintStackTrace                       string = "DontUsePrintStackTrace"
	CatchingInterruptedExceptionWithoutInterrupt string = "catchingInterruptedExceptionWithoutInterrupt"
)

func getSarifResponseJson2(filePath string, repositoryUrl string) string {
	filePath = strings.ReplaceAll(filePath, `\`, `\\`)
	findingId1 := deriveFindingId(repositoryUrl, "java/"+DontUsePrintStackTrace)
	findingId2 := deriveFindingId(repositoryUrl, "java/"+CatchingInterruptedExceptionWithoutInterrupt)
	return fmt.Sprintf(`{
  "type": "sarif",
  "progress": 1,
  "status": "COMPLETE",
  "timing": {
    "fetchingCode": 2,
    "queue": 22,
    "analysis": 3015
  },
  "coverage": [
    {
      "files": 1,
      "isSupported": false,
      "lang": "DIGITAL CommandData Language"
    },
    {
      "files": 1,
      "isSupported": true,
      "lang": "Java"
    }
  ],
  "sarif": {
    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [
      {
        "tool": {
          "driver": {
            "name": "SnykCode",
            "semanticVersion": "1.0.0",
            "version": "1.0.0",
            "rules": [
              {
                "id": "java/%[1]s",
                "name": "%[1]s",
                "shortDescription": {
                  "text": "%[1]s"
                },
                "defaultConfiguration": {
                  "level": "note"
                },
                "help": {
                  "markdown": "",
                  "text": ""
                },
                "properties": {
                  "tags": [
                    "java",
                    "maintenance",
                    "bug",
                    "logging",
                    "exception",
                    "error"
                  ],
                  "categories": [
                    "Security"
                  ],
                  "exampleCommitFixes": [
                    {
                      "commitURL": "https://github.com/apache/flink/commit/5d7c5620804eddd59206b24c87ffc89c12fd1184?diff=split#diff-86ec3e3884662ba3b5f4bb5050221fd6L94",
                      "lines": [
                        {
                          "line": "try {",
                          "lineNumber": 1,
                          "lineChange": "none"
                        },
                        {
                          "line": "  newCopy.read(dis);",
                          "lineNumber": 2,
                          "lineChange": "none"
                        },
                        {
                          "line": "} catch (IOException e) {",
                          "lineNumber": 3,
                          "lineChange": "none"
                        }
                      ]
                    }
                  ],
                  "exampleCommitDescriptions": [
                    "improve logging and testing",
                    "more tests, exceptions",
                    "log errors to the log file"
                  ],
                  "precision": "very-high",
                  "repoDatasetSize": 5854
                }
              },
              {
                "id": "java/%[2]s",
                "name": "%[2]s",
                "shortDescription": {
                  "text": "%[2]s"
                },
                "defaultConfiguration": {
                  "level": "warning"
                },
                "help": {
                  "markdown": "",
                  "text": ""
                },
                "properties": {
                  "tags": [
                    "java",
                    "bug",
                    "maintenance",
                    "import",
                    "remoting.jar",
                    "overwrite"
                  ],
                  "categories": [
                    "Security"
                  ],
                  "exampleCommitFixes": [
                    {
                      "commitURL": "https://github.com/markusfisch/ShaderEditor/commit/ea90be086b71df55a675a4a75d35c6f294a634a9?diff=split#diff-924648dd89d8c5ea66b90291ac693c9aL739",
                      "lines": [
                        {
                          "line": "    Thread.sleep(100);",
                          "lineNumber": 1,
                          "lineChange": "none"
                        },
                        {
                          "line": "  }",
                          "lineNumber": 2,
                          "lineChange": "none"
                        },
                        {
                          "line": "} catch (InterruptedException e) {",
                          "lineNumber": 3,
                          "lineChange": "none"
                        }
                      ]
                    }
                  ],
                  "exampleCommitDescriptions": [
                    "Clean up import statements in java code.",
                    "Overwrite remoting.jar only when necessary."
                  ],
                  "precision": "very-high",
                  "repoDatasetSize": 26
                }
              }
            ]
          }
        },
        "results": [
          {
            "ruleId": "java/%[1]s",
            "ruleIndex": 0,
            "level": "note",
            "message": {
              "text": "Printing the stack trace of java.lang.InterruptedException. Production code should not use printStackTrace.",
							"markdown": "Printing the stack trace of {0}. Production code should not use {1}. {2}",
							"arguments": [
								"[java.lang.InterruptedException](0)",
								"[printStackTrace](1)(2)",
								"[This is a test argument](3)"
							]
            },
            "locations": [
              {
                "physicalLocation": {
                  "artifactLocation": {
                    "uri": "%[3]s",
                    "uriBaseId": "dummy"
                  },
                  "region": {
                    "startLine": 6,
                    "endLine": 6,
                    "startColumn": 7,
                    "endColumn": 7
                  }
                }
              }
            ],
            "fingerprints": {
              "0": "35bc91513238a0a06af1824552fb3f838201f6fbbf1d76632b2604242e838d20",
              "1": "c2e08f55.1333c445.d1699128.15932eef.606b2add.34c3b532.4a752797.e9000d02.c2e08f55.1333c445.cd271e66.e22980a8.d31a8364.2f2c7742.4a752797.54d46e25",
              "snyk/asset/finding/v1": "%[4]s"
            },
            "codeFlows": [
              {
                "threadFlows": [
                  {
                    "locations": [
                      {
                        "location": {
                          "id": 0,
                          "physicalLocation": {
                            "artifactLocation": {
                              "uri": "%[3]s",
                              "uriBaseId": "dummy"
                            },
                            "region": {
                              "startLine": 1,
                              "endLine": 2,
                              "startColumn": 1,
                              "endColumn": 4
                            }
                          }
                        }
                      },
                      {
                        "location": {
                          "id": 1,
                          "physicalLocation": {
                            "artifactLocation": {
																"uri": "%[3]s",
                              "uriBaseId": "dummy"
                            },
                            "region": {
                              "startLine": 2,
                              "endLine": 2,
                              "startColumn": 1,
                              "endColumn": 4
                            }
                          }
                        }
                      }
                    ]
                  }
                ]
              }
            ],
            "properties": {
              "priorityScore": 550,
              "priorityScoreFactors": [
                {
                  "label": true,
                  "type": "hotFileSource"
                },
                {
                  "label": true,
                  "type": "fixExamples"
                },
                {
                  "label": true,
                  "type": "commonlyFixed"
                }
              ],
							"isAutofixable": true
            }
          },
          {
            "ruleId": "java/%[2]s",
            "ruleIndex": 1,
            "level": "warning",
            "message": {
              "text": "Either rethrow this java.lang.InterruptedException or set the interrupted flag on the current thread with 'Thread.currentThread().interrupt()'. Otherwise the information that the current thread was interrupted will be lost.",
              "markdown": "Either rethrow this {0} or set the interrupted flag on the current thread with 'Thread.currentThread().interrupt()'. Otherwise the information that the current thread was interrupted will be lost.",
              "arguments": [
                "[java.lang.InterruptedException](0)"
              ]
            },
						"suppressions": [
							{
								"justification": "False positive",
								"properties": {
									"category": "wont-fix",
									"expiration": "2024-07-11T10:06:44Z",
									"ignoredOn": "2024-02-23T16:08:25Z",
									"ignoredBy": {
										"name": "Neil M",
										"email": "test@test.io"
									}
								}
							}
						],
            "locations": [
              {
                "physicalLocation": {
                  "artifactLocation": {
                    "uri": "%[3]s",
                    "uriBaseId": "dummy"
                  },
                  "region": {
                    "startLine": 1,
                    "endLine": 2,
                    "startColumn": 1,
                    "endColumn": 5
                  }
                }
              }
            ],
            "fingerprints": {
              "0": "4ee04cfd17e0a8bee301d4741b26962f0a9630ac811ab48c06513857c3319f4c",
              "1": "c2e08f55.1333c445.cd271e66.e22980a8.d31a8364.2f2c7742.4a752797.54d46e25.c2e08f55.1333c445.cd271e66.e22980a8.d31a8364.2f2c7742.4a752797.54d46e25",
              "snyk/asset/finding/v1": "%[5]s"
            },
            "codeFlows": [
              {
                "threadFlows": [
                  {
                    "locations": [
                      {
                        "location": {
                          "id": 0,
                          "physicalLocation": {
                            "artifactLocation": {
                              "uri": "%[3]s",
                              "uriBaseId": "dummy"
                            },
                            "region": {
                              "startLine": 1,
                              "endLine": 1,
                              "startColumn": 1,
                              "endColumn": 4
                            }
                          }
                        }
                      }
                    ]
                  }
                ]
              }
            ],
            "properties": {
              "priorityScore": 600,
              "priorityScoreFactors": [
                {
                  "label": true,
                  "type": "hotFileSource"
                },
                {
                  "label": true,
                  "type": "fixExamples"
                }
              ],
							"isAutofixable": true
            }
          }
        ],
        "properties": {
          "coverage": [
            {
              "files": 1,
              "isSupported": false,
              "lang": "DIGITAL CommandData Language"
            },
            {
              "files": 1,
              "isSupported": true,
              "lang": "Java"
            }
          ]
        }
      }
    ]
  }
}
`, DontUsePrintStackTrace, CatchingInterruptedExceptionWithoutInterrupt, filePath, findingId1, findingId2)
}

func (f *FakeCodeScannerClient) UploadAndAnalyze(
	_ context.Context,
	_ string,
	target scan.Target,
	files <-chan string,
	_ map[string]bool,
) (*codeClientSarif.SarifResponse, string, error) {
	if repoTarget, ok := target.(*scan.RepositoryTarget); ok {
		f.RepositoryUrl = repoTarget.GetRepositoryUrl()
	}

	var allFiles []string
	for file := range files {
		allFiles = append(allFiles, file)
	}
	f.UploadAndAnalyzeWasCalled = true

	var sourceFiles []string
	for _, file := range allFiles {
		if !strings.HasPrefix(filepath.Base(file), ".") {
			sourceFiles = append(sourceFiles, file)
		}
	}
	if len(sourceFiles) == 0 {
		if len(allFiles) > 0 {
			sourceFiles = allFiles[:1]
		} else {
			sourceFiles = []string{""}
		}
	}

	var analysisResponse codeClientSarif.SarifResponse
	for i, file := range sourceFiles {
		var perFile codeClientSarif.SarifResponse
		responseJson := getSarifResponseJson2(filepath.Base(file), f.RepositoryUrl)
		if err := json.Unmarshal([]byte(responseJson), &perFile); err != nil {
			return nil, "", err
		}
		if i == 0 {
			analysisResponse = perFile
		} else if len(analysisResponse.Sarif.Runs) > 0 && len(perFile.Sarif.Runs) > 0 {
			analysisResponse.Sarif.Runs[0].Results = append(analysisResponse.Sarif.Runs[0].Results, perFile.Sarif.Runs[0].Results...)
		}
	}
	return &analysisResponse, "", nil
}

func (f *FakeCodeScannerClient) Upload(context.Context, string, scan.Target, <-chan string, map[string]bool) (bundle.Bundle, error) {
	panic("Not implemented")
}

func (f *FakeCodeScannerClient) UploadAndAnalyzeLegacy(
	ctx context.Context,
	requestId string,
	target scan.Target,
	_ string,
	files <-chan string,
	changedFiles map[string]bool,
	statusChannel chan<- scan.LegacyScanStatus,
) (*codeClientSarif.SarifResponse, string, error) {
	defer close(statusChannel)
	f.LegacyUploadWasCalled = true
	return f.UploadAndAnalyze(ctx, requestId, target, files, changedFiles)
}

// NewFakeCodeScannerClient creates a fake code scanner for testing
func NewFakeCodeScannerClient(sc *Scanner, folderConfig *types.FolderConfig) (codeClient.CodeScanner, error) {
	// Extract the org that would be used for this folder config
	org := config.FolderOrganization(sc.engine.GetConfiguration(), folderConfig.FolderPath, sc.engine.GetLogger())
	return &FakeCodeScannerClient{
		Organization: org,
	}, nil
}
