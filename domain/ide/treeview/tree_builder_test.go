/*
 * © 2026 Snyk Limited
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

package treeview

import (
	"fmt"
	"strings"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/snyk/code-client-go/pkg/code/sast_contract"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/snyk-ls/application/config"
	"github.com/snyk/snyk-ls/domain/snyk"
	"github.com/snyk/snyk-ls/infrastructure/utils"
	"github.com/snyk/snyk-ls/internal/product"
	"github.com/snyk/snyk-ls/internal/testutil"
	"github.com/snyk/snyk-ls/internal/types"
	"github.com/snyk/snyk-ls/internal/types/mock_types"
)

func TestBuildTree_EmptyWorkspace_ReturnsEmptyNodes(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockWorkspace := mock_types.NewMockWorkspace(ctrl)
	mockWorkspace.EXPECT().Folders().Return(nil)

	builder := newBuilderWithCompletedScans()
	data := builder.BuildTree(mockWorkspace)

	assert.Empty(t, data.Nodes)
	assert.False(t, data.MultiRoot)
}

func TestBuildTree_NoFolders_ReturnsEmptyNodes(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockWorkspace := mock_types.NewMockWorkspace(ctrl)
	mockWorkspace.EXPECT().Folders().Return([]types.Folder{})

	builder := newBuilderWithCompletedScans()
	data := builder.BuildTree(mockWorkspace)

	assert.Empty(t, data.Nodes)
}

func TestBuildTree_SingleFolder_SingleProduct_SingleFile_SingleIssue(t *testing.T) {
	filePath := types.FilePath("/project/src/main.go")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductCode
	issue.Severity = types.High
	issue.AdditionalData = &snyk.CodeIssueData{
		Key:   "key-1",
		Title: "SQL Injection",
	}

	issuesByFile := snyk.IssuesByFile{filePath: []types.Issue{issue}}
	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeCodeSecurity: true,
	}

	builder := newBuilderWithCompletedScans()
	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issuesByFile,
			FilteredIssues:      issuesByFile,
		},
	})

	assert.False(t, data.MultiRoot)
	// All 4 products are emitted; find the Code product node
	require.Equal(t, 4, len(data.Nodes), "should have 4 product roots")
	productNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, productNode, "should have Code product node")
	assert.Equal(t, NodeTypeProduct, productNode.Type)
	assert.Equal(t, product.ProductCode, productNode.Product)

	// Product should have info + file children
	fileNode := findChildByType(productNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode, "should have a file node")
	assert.Contains(t, fileNode.Label, "main.go")

	// File should have issue children
	issueNodes := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 1, len(issueNodes))
	assert.Equal(t, types.High, issueNodes[0].Severity)
}

func TestBuildTree_MultiFolder_GroupsByFolder(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath1 := types.FilePath("/project-a/main.go")
	issue1 := testutil.NewMockIssue("issue-1", filePath1)
	issue1.Product = product.ProductOpenSource

	filePath2 := types.FilePath("/project-b/app.go")
	issue2 := testutil.NewMockIssue("issue-2", filePath2)
	issue2.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project-a",
			FolderName:          "project-a",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           snyk.IssuesByFile{filePath1: {issue1}},
			FilteredIssues:      snyk.IssuesByFile{filePath1: {issue1}},
		},
		{
			FolderPath:          "/project-b",
			FolderName:          "project-b",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           snyk.IssuesByFile{filePath2: {issue2}},
			FilteredIssues:      snyk.IssuesByFile{filePath2: {issue2}},
		},
	})

	assert.True(t, data.MultiRoot, "multi-root workspace should be flagged")
	require.Equal(t, 2, len(data.Nodes), "should have 2 folder-level nodes")
	assert.Equal(t, NodeTypeFolder, data.Nodes[0].Type)
	assert.Equal(t, NodeTypeFolder, data.Nodes[1].Type)
}

func TestBuildTree_SingleFolder_DeltaEnabled_ShowsFolderNode(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "XSS"}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		DeltaEnabled:        true,
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           snyk.IssuesByFile{filePath: {issue}},
		FilteredIssues:      snyk.IssuesByFile{filePath: {issue}},
	}})

	require.Equal(t, 1, len(data.Nodes), "single-folder with delta should have 1 folder node")
	assert.Equal(t, NodeTypeFolder, data.Nodes[0].Type, "root node should be a folder node when delta is enabled")
	assert.Equal(t, "project", data.Nodes[0].Label)

	// Product nodes should be children of the folder node
	productNodes := filterChildrenByType(data.Nodes[0].Children, NodeTypeProduct)
	assert.Greater(t, len(productNodes), 0, "folder node should contain product children")
}

func TestBuildTree_SingleFolder_DeltaDisabled_NoFolderNode(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "XSS"}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		DeltaEnabled:        false,
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           snyk.IssuesByFile{filePath: {issue}},
		FilteredIssues:      snyk.IssuesByFile{filePath: {issue}},
	}})

	// Root nodes should be product nodes directly (no folder wrapper)
	assert.False(t, data.MultiRoot)
	for _, n := range data.Nodes {
		assert.Equal(t, NodeTypeProduct, n.Type, "root nodes should be product nodes when delta is disabled")
	}
}

func TestBuildTree_SortIssuesBySeverity(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issueLow := testutil.NewMockIssueWithSeverity("low-1", filePath, types.Low)
	issueLow.Product = product.ProductCode
	issueLow.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Low Issue"}

	issueCrit := testutil.NewMockIssueWithSeverity("crit-1", filePath, types.Critical)
	issueCrit.Product = product.ProductCode
	issueCrit.AdditionalData = &snyk.CodeIssueData{Key: "k2", Title: "Critical Issue"}

	issueMed := testutil.NewMockIssueWithSeverity("med-1", filePath, types.Medium)
	issueMed.Product = product.ProductCode
	issueMed.AdditionalData = &snyk.CodeIssueData{Key: "k3", Title: "Medium Issue"}

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeCodeSecurity: true,
	}
	issues := snyk.IssuesByFile{filePath: {issueLow, issueCrit, issueMed}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	productNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, productNode)
	fileNode := findChildByType(productNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	issueChildren := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 3, len(issueChildren))

	// Issues sorted: Critical first, then Medium, Low
	assert.Equal(t, types.Critical, issueChildren[0].Severity)
	assert.Equal(t, types.Medium, issueChildren[1].Severity)
	assert.Equal(t, types.Low, issueChildren[2].Severity)
}

func TestBuildTree_SortFilesAlphabetically(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	fileZ := types.FilePath("/project/z_file.go")
	fileA := types.FilePath("/project/a_file.go")
	issueZ := testutil.NewMockIssue("z-1", fileZ)
	issueZ.Product = product.ProductOpenSource
	issueA := testutil.NewMockIssue("a-1", fileA)
	issueA.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}
	issues := snyk.IssuesByFile{fileZ: {issueZ}, fileA: {issueA}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	productNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, productNode)
	fileNodes := filterChildrenByType(productNode.Children, NodeTypeFile)
	require.Equal(t, 2, len(fileNodes))
	assert.Contains(t, fileNodes[0].Label, "a_file.go")
	assert.Contains(t, fileNodes[1].Label, "z_file.go")
}

func TestBuildTree_IgnoredIssue_FlaggedOnNode(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issue := testutil.NewMockIssueWithIgnored("ign-1", filePath, true)
	issue.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}
	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	productNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, productNode)
	fileNode := findChildByType(productNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	issueChildren := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 1, len(issueChildren))
	assert.True(t, issueChildren[0].IsIgnored)
}

func TestBuildTree_MultipleProducts_SeparateRoots(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	codeIssue := testutil.NewMockIssue("code-1", filePath)
	codeIssue.Product = product.ProductCode
	codeIssue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Code Issue"}

	ossIssue := testutil.NewMockIssue("oss-1", filePath)
	ossIssue.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeCodeSecurity: true,
		product.FilterableIssueTypeOpenSource:   true,
	}
	issues := snyk.IssuesByFile{filePath: {codeIssue, ossIssue}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	// Should have separate product roots
	require.GreaterOrEqual(t, len(data.Nodes), 2)
	productTypes := make(map[product.Product]bool)
	for _, node := range data.Nodes {
		if node.Type == NodeTypeProduct {
			productTypes[node.Product] = true
		}
	}
	assert.True(t, productTypes[product.ProductCode], "should have Code product root")
	assert.True(t, productTypes[product.ProductOpenSource], "should have OSS product root")
}

func TestBuildTree_ProductDescription_ContainsIssueCount(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issue1 := testutil.NewMockIssue("oss-1", filePath)
	issue1.Product = product.ProductOpenSource
	issue2 := testutil.NewMockIssue("oss-2", filePath)
	issue2.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}
	issues := snyk.IssuesByFile{filePath: {issue1, issue2}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	productNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, productNode)
	assert.Contains(t, productNode.Description, "2")
}

func TestBuildTree_FileDescription_ContainsIssueCount(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issue1 := testutil.NewMockIssue("oss-1", filePath)
	issue1.Product = product.ProductOpenSource
	issue2 := testutil.NewMockIssue("oss-2", filePath)
	issue2.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}
	issues := snyk.IssuesByFile{filePath: {issue1, issue2}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	productNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, productNode)
	fileNode := findChildByType(productNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.Contains(t, fileNode.Description, "2")
}

func TestBuildTree_TotalIssues_ComputedAcrossAllProducts(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	codeIssue := testutil.NewMockIssue("code-1", filePath)
	codeIssue.Product = product.ProductCode
	codeIssue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Code Issue"}

	ossIssue := testutil.NewMockIssue("oss-1", filePath)
	ossIssue.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeCodeSecurity: true,
		product.FilterableIssueTypeOpenSource:   true,
	}
	issues := snyk.IssuesByFile{filePath: {codeIssue, ossIssue}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	assert.Equal(t, 2, data.TotalIssues, "TotalIssues should count all issues across products")
}

func TestBuildTree_FileNodes_HaveProductSet(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issue := testutil.NewMockIssue("oss-1", filePath)
	issue.Product = product.ProductOpenSource

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}
	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	productNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, productNode)
	fileNode := findChildByType(productNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.Equal(t, product.ProductOpenSource, fileNode.Product, "file nodes should have product set")
}

func TestBuildTree_IssuesSortedByPriority_NotJustSeverityEnum(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	// Two high-severity issues with different priority scores
	issueHighLowScore := testutil.NewMockIssueWithSeverity("high-low", filePath, types.High)
	issueHighLowScore.Product = product.ProductCode
	issueHighLowScore.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "High Low Score", PriorityScore: 100}

	issueHighHighScore := testutil.NewMockIssueWithSeverity("high-high", filePath, types.High)
	issueHighHighScore.Product = product.ProductCode
	issueHighHighScore.AdditionalData = &snyk.CodeIssueData{Key: "k2", Title: "High High Score", PriorityScore: 900}

	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeCodeSecurity: true,
	}
	issues := snyk.IssuesByFile{filePath: {issueHighLowScore, issueHighHighScore}}

	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issues,
			FilteredIssues:      issues,
		},
	})

	productNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, productNode)
	fileNode := findChildByType(productNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	issueChildren := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 2, len(issueChildren))

	// Higher score should come first (sortIssuesByPriority sorts descending)
	// Labels now include [line,col] for Code issues
	assert.Contains(t, issueChildren[0].Label, "High High Score")
	assert.Contains(t, issueChildren[1].Label, "High Low Score")
}

func TestSortIssuesByPriority_CriticalBeforeHigh(t *testing.T) {
	filePath := types.FilePath("/project/main.go")
	issueCrit := testutil.NewMockIssueWithSeverity("crit-1", filePath, types.Critical)
	issueCrit.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Critical"}

	issueHigh := testutil.NewMockIssueWithSeverity("high-1", filePath, types.High)
	issueHigh.AdditionalData = &snyk.CodeIssueData{Key: "k2", Title: "High"}

	issues := []types.Issue{issueHigh, issueCrit}
	sortIssuesByPriority(issues)

	assert.Equal(t, types.Critical, issues[0].GetSeverity())
	assert.Equal(t, types.High, issues[1].GetSeverity())
}

func TestSortIssuesByPriority_SameSeverity_HigherScoreFirst(t *testing.T) {
	filePath := types.FilePath("/project/main.go")
	issueLow := testutil.NewMockIssueWithSeverity("h-low", filePath, types.High)
	issueLow.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Low Score", PriorityScore: 50}

	issueHighScore := testutil.NewMockIssueWithSeverity("h-high", filePath, types.High)
	issueHighScore.AdditionalData = &snyk.CodeIssueData{Key: "k2", Title: "High Score", PriorityScore: 999}

	issues := []types.Issue{issueLow, issueHighScore}
	sortIssuesByPriority(issues)

	assert.Equal(t, "h-high", issues[0].GetID())
	assert.Equal(t, "h-low", issues[1].GetID())
}

// --- Step 4.3: Severity breakdown, info nodes, labels ---

func TestBuildTree_ProductNode_SeverityBreakdownDescription(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issueHigh := testutil.NewMockIssueWithSeverity("h-1", filePath, types.High)
	issueHigh.Product = product.ProductOpenSource
	issueHigh.AdditionalData = snyk.OssIssueData{Key: "k1", Title: "Vuln A"}

	issueMed1 := testutil.NewMockIssueWithSeverity("m-1", filePath, types.Medium)
	issueMed1.Product = product.ProductOpenSource
	issueMed1.AdditionalData = snyk.OssIssueData{Key: "k2", Title: "Vuln B"}

	issueMed2 := testutil.NewMockIssueWithSeverity("m-2", filePath, types.Medium)
	issueMed2.Product = product.ProductOpenSource
	issueMed2.AdditionalData = snyk.OssIssueData{Key: "k3", Title: "Vuln C"}

	issues := snyk.IssuesByFile{filePath: {issueHigh, issueMed1, issueMed2}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	require.GreaterOrEqual(t, len(data.Nodes), 1)
	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode, "should have OSS product node")
	assert.NotContains(t, ossNode.Description, "critical", "0-count severities should be omitted")
	assert.Contains(t, ossNode.Description, "1 high")
	assert.Contains(t, ossNode.Description, "2 medium")
	assert.NotContains(t, ossNode.Description, "low", "0-count severities should be omitted")
	assert.NotNil(t, ossNode.SeverityCounts)
	assert.Equal(t, 0, ossNode.SeverityCounts.Critical)
	assert.Equal(t, 1, ossNode.SeverityCounts.High)
	assert.Equal(t, 2, ossNode.SeverityCounts.Medium)
	assert.Equal(t, 0, ossNode.SeverityCounts.Low)
}

func TestBuildTree_ProductNode_IssueCountInfoChild(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue1 := testutil.NewMockIssueWithSeverity("h-1", filePath, types.High)
	issue1.Product = product.ProductOpenSource
	issue1.AdditionalData = snyk.OssIssueData{Key: "k1", Title: "Vuln"}

	issue2 := testutil.NewMockIssueWithSeverity("m-1", filePath, types.Medium)
	issue2.Product = product.ProductOpenSource
	issue2.AdditionalData = snyk.OssIssueData{Key: "k2", Title: "Vuln2"}

	issues := snyk.IssuesByFile{filePath: {issue1, issue2}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)

	infoNodes := filterChildrenByType(ossNode.Children, NodeTypeInfo)
	require.GreaterOrEqual(t, len(infoNodes), 1, "should have at least 1 info node")
	assert.Contains(t, infoNodes[0].Label, "2 issues", "first info node should show issue count")
}

func TestBuildTree_ProductNode_FixableInfoChild(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("h-1", filePath, types.High)
	issue.Product = product.ProductOpenSource
	issue.AdditionalData = snyk.OssIssueData{
		Key: "k1", Title: "Vuln", IsUpgradable: true,
		UpgradePath: []any{"", "pkg@2.0.0"}, From: []string{"", "pkg@1.0.0"},
	}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)

	infoNodes := filterChildrenByType(ossNode.Children, NodeTypeInfo)
	fixableNode := findInfoNodeContaining(infoNodes, "fixable")
	require.NotNil(t, fixableNode, "should have fixable info node")
	assert.Contains(t, fixableNode.Label, "1")
	assert.Contains(t, fixableNode.Label, "fixable")
}

func TestBuildTree_ProductNode_ZeroFixable_ShowsNoFixableMessage(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("h-1", filePath, types.High)
	issue.Product = product.ProductOpenSource
	issue.AdditionalData = snyk.OssIssueData{Key: "k1", Title: "Vuln"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)

	infoNodes := filterChildrenByType(ossNode.Children, NodeTypeInfo)
	noFixableNode := findInfoNodeContaining(infoNodes, "no issues automatically fixable")
	require.NotNil(t, noFixableNode, "should have 'no fixable' info node")
}

// codeIssue is a small helper for the Agent-Fix gating tests below.
func codeIssue(t *testing.T, id string, hasAIFix bool) *snyk.Issue {
	t.Helper()
	issue := testutil.NewMockIssueWithSeverity(id, "/project/main.go", types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = snyk.CodeIssueData{Key: id, Title: "Hardcoded Secret", HasAIFix: hasAIFix}
	return issue
}

func TestBuildTree_Code_AgentFixEnabled_ShowsFixableLine(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	issue := codeIssue(t, "code-1", true)
	issues := snyk.IssuesByFile{issue.AffectedFilePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
		AgentFixEnabled: true,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	fixableNode := findInfoNodeContaining(infoNodes, "fixable")
	require.NotNil(t, fixableNode, "Code with Agent Fix enabled should show the fixable line")
	assert.Contains(t, fixableNode.Label, "fixable automatically")
}

func TestBuildTree_Code_AgentFixDisabled_HidesFixableLine(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	issue := codeIssue(t, "code-1", true) // fixable, but Agent Fix is off
	issues := snyk.IssuesByFile{issue.AffectedFilePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
		AgentFixEnabled: false,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	assert.Nil(t, findInfoNodeContaining(infoNodes, "fixable"),
		"Code with Agent Fix disabled must hide the fixable line entirely")
	// The issue-count line must still be present so the product node isn't empty.
	require.NotEmpty(t, infoNodes, "issue-count info node should still render")
}

func TestBuildTree_Code_AgentFixDisabled_NoFixableIssues_HidesNoFixableLine(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	issue := codeIssue(t, "code-1", false) // not fixable
	issues := snyk.IssuesByFile{issue.AffectedFilePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
		AgentFixEnabled: false,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	assert.Nil(t, findInfoNodeContaining(infoNodes, "automatically fixable"),
		"Code with Agent Fix disabled must not show the 'no issues automatically fixable' line either")
}

// TestBuildTree_Code_AgentFixEnabled_ZeroFixable_ShowsNoFixableMessage covers the branch
// at tree_builder.go where AgentFixEnabled=true but fixableCount==0: the "no issues
// automatically fixable" message must appear (tree_builder.go:420).
func TestBuildTree_Code_AgentFixEnabled_ZeroFixable_ShowsNoFixableMessage(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	issue := codeIssue(t, "code-1", false) // HasAIFix=false → fixableCount stays 0
	issues := snyk.IssuesByFile{issue.AffectedFilePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
		AgentFixEnabled: true,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	fixableNode := findInfoNodeContaining(infoNodes, "no issues automatically fixable")
	require.NotNil(t, fixableNode, "Code with Agent Fix enabled and zero fixable issues should show 'no issues automatically fixable'")
	assert.Contains(t, fixableNode.Label, "no issues automatically fixable")
}

func TestBuildTree_IaCAndSecrets_NeverShowFixableLine(t *testing.T) {
	cases := []struct {
		name       string
		prod       product.Product
		filterType product.FilterableIssueType
		additional types.IssueAdditionalData
	}{
		{"IaC", product.ProductInfrastructureAsCode, product.FilterableIssueTypeInfrastructureAsCode, snyk.IaCIssueData{Key: "iac-1"}},
		{"Secrets", product.ProductSecrets, product.FilterableIssueTypeSecrets, snyk.SecretsIssueData{Key: "sec-1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			builder := newBuilderWithCompletedScans()
			issue := testutil.NewMockIssueWithSeverity("issue-1", "/project/main.go", types.High)
			issue.Product = tc.prod
			issue.AdditionalData = tc.additional
			issues := snyk.IssuesByFile{issue.AffectedFilePath: {issue}}

			data := builder.BuildTreeFromFolderData([]FolderData{{
				FolderPath: "/project", FolderName: "project",
				SupportedIssueTypes: map[product.FilterableIssueType]bool{tc.filterType: true},
				AllIssues:           issues, FilteredIssues: issues,
			}})

			node := findChildByProduct(data.Nodes, tc.prod)
			require.NotNil(t, node)
			infoNodes := filterChildrenByType(node.Children, NodeTypeInfo)
			assert.Nil(t, findInfoNodeContaining(infoNodes, "fixable"),
				"%s must never show a fixable line", tc.name)
		})
	}
}

// fakeFilteringFolder adapts a MockFolder (which satisfies types.Folder) to also implement
// snyk.FilteringIssueProvider, returning a fixed set of issues. BuildTree requires a value that
// is both, and the generated MockFolder does not expose the issue-provider methods.
type fakeFilteringFolder struct {
	*mock_types.MockFolder
	issues snyk.IssuesByFile
}

func (f *fakeFilteringFolder) Issues() snyk.IssuesByFile { return f.issues }
func (f *fakeFilteringFolder) FilterIssues(issues snyk.IssuesByFile, _ map[product.FilterableIssueType]bool) snyk.IssuesByFile {
	return issues
}
func (f *fakeFilteringFolder) IssuesForFile(path types.FilePath) []types.Issue          { return f.issues[path] }
func (f *fakeFilteringFolder) IssuesForRange(types.FilePath, types.Range) []types.Issue { return nil }
func (f *fakeFilteringFolder) Issue(string) types.Issue                                 { return nil }

// TestBuildTree_ReadsAgentFixEnabledFromSastSettings exercises the production wiring in
// BuildTree (not BuildTreeFromFolderData): it seeds SAST settings into config exactly as
// the settings fetch does, and asserts BuildTree reads AutofixEnabled through
// GetSastSettings(cfg.Conf(), cfg.FolderPath) and gates the Code fixable line on it.
func TestBuildTree_ReadsAgentFixEnabledFromSastSettings(t *testing.T) {
	cases := []struct {
		name           string
		autofixEnabled bool
		wantFixable    bool
	}{
		{"autofix enabled in SAST settings shows the Code fixable line", true, true},
		{"autofix disabled in SAST settings hides the Code fixable line", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine := testutil.UnitTest(t)
			conf := engine.GetConfiguration()
			folderPath := types.FilePath("/project")

			// Seed SAST settings the same way the settings fetch does, so BuildTree's
			// GetSastSettings read returns them for this folder.
			types.SetSastSettings(conf, folderPath, &sast_contract.SastResponse{
				SastEnabled:    true,
				AutofixEnabled: tc.autofixEnabled,
			})
			fc := &types.FolderConfig{
				FolderPath:     folderPath,
				ConfigResolver: types.NewMinimalConfigResolver(conf),
				Engine:         engine,
			}

			// One fixable Code issue so the product node renders a fixable line.
			issue := codeIssue(t, "code-1", true)
			issues := snyk.IssuesByFile{issue.AffectedFilePath: {issue}}

			ctrl := gomock.NewController(t)
			folder := mock_types.NewMockFolder(ctrl)
			folder.EXPECT().Path().Return(folderPath).AnyTimes()
			folder.EXPECT().Name().Return("project").AnyTimes()
			folder.EXPECT().FolderConfigReadOnly().Return(fc).AnyTimes()
			folder.EXPECT().DisplayableIssueTypesFromConfig(gomock.Any()).
				Return(map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true}).AnyTimes()
			folder.EXPECT().IsDeltaFindingsEnabledFromConfig(gomock.Any()).Return(false).AnyTimes()
			folder.EXPECT().IssueViewOptionsFromConfig(gomock.Any()).Return(types.IssueViewOptions{}).AnyTimes()

			// MockFolder satisfies types.Folder but not snyk.FilteringIssueProvider (the
			// real *workspace.Folder adds those methods); wrap it so BuildTree's
			// f.(snyk.FilteringIssueProvider) assertion succeeds and returns our issues.
			ff := &fakeFilteringFolder{MockFolder: folder, issues: issues}

			ws := mock_types.NewMockWorkspace(ctrl)
			ws.EXPECT().Folders().Return([]types.Folder{ff}).AnyTimes()
			ws.EXPECT().GetFolderTrust().Return([]types.Folder{ff}, nil).AnyTimes()

			builder := newBuilderWithCompletedScans()
			data := builder.BuildTree(ws)

			codeNode := findChildByProduct(data.Nodes, product.ProductCode)
			require.NotNil(t, codeNode)
			infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
			fixableNode := findInfoNodeContaining(infoNodes, "fixable")
			if tc.wantFixable {
				require.NotNil(t, fixableNode, "Code fixable line should show when SAST autofix is enabled")
				assert.Contains(t, fixableNode.Label, "fixable automatically")
			} else {
				assert.Nil(t, fixableNode, "Code fixable line should be hidden when SAST autofix is disabled")
			}
		})
	}
}

func TestBuildTree_ReadsOrganizationFromFolderConfig(t *testing.T) {
	cases := []struct {
		name                string
		preferredOrg        string
		autoDeterminedOrg   string
		globalOrg           string
		orgSetByUser        bool
		globalOrgSetByUser  bool
		newBuilder          func() *TreeBuilder
		wantOrgInTooltip    string
		wantSourcePhrase    string
		wantNotSourcePhrase string
	}{
		{
			name:                "auto-selected organization from AutoDeterminedOrg",
			autoDeterminedOrg:   "folder-auto-org",
			orgSetByUser:        false,
			wantOrgInTooltip:    "folder-auto-org",
			wantSourcePhrase:    "auto-selected",
			wantNotSourcePhrase: "chosen in settings",
		},
		{
			name:                "organization chosen in settings from PreferredOrg",
			preferredOrg:        "folder-settings-org",
			orgSetByUser:        true,
			wantOrgInTooltip:    "folder-settings-org",
			wantSourcePhrase:    "chosen in settings",
			wantNotSourcePhrase: "auto-selected",
		},
		{
			name:                "empty preferred organization falls back to account default global org",
			autoDeterminedOrg:   "folder-auto-org",
			globalOrg:           "00000000-0000-0000-0000-000000000088",
			orgSetByUser:        true,
			globalOrgSetByUser:  false,
			wantOrgInTooltip:    "ID 00000000-0000-0000-0000-000000000088",
			wantSourcePhrase:    "auto-selected",
			wantNotSourcePhrase: "chosen in settings",
		},
		{
			name:                "global fallback organization with nil logger",
			globalOrg:           "00000000-0000-0000-0000-000000000099",
			orgSetByUser:        false,
			globalOrgSetByUser:  true,
			newBuilder:          func() *TreeBuilder { return NewTreeBuilder(nil) },
			wantOrgInTooltip:    "ID 00000000-0000-0000-0000-000000000099",
			wantSourcePhrase:    "chosen in settings",
			wantNotSourcePhrase: "auto-selected",
		},
		{
			name:                "global fallback organization with zero-value builder",
			globalOrg:           "00000000-0000-0000-0000-000000000099",
			orgSetByUser:        false,
			newBuilder:          func() *TreeBuilder { return &TreeBuilder{} },
			wantOrgInTooltip:    "ID 00000000-0000-0000-0000-000000000099",
			wantSourcePhrase:    "auto-selected",
			wantNotSourcePhrase: "chosen in settings",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine := testutil.UnitTest(t)
			conf := engine.GetConfiguration()
			folderPath := types.FilePath("/project")

			if tc.globalOrgSetByUser {
				config.SetOrganization(conf, tc.globalOrg)
			} else {
				config.ResetOrganization(conf)
				conf.Set(configuration.ORGANIZATION, tc.globalOrg)
			}
			types.SetPreferredOrgAndOrgSetByUser(conf, folderPath, tc.preferredOrg, tc.orgSetByUser)
			if tc.autoDeterminedOrg != "" {
				types.SetAutoDeterminedOrg(conf, folderPath, tc.autoDeterminedOrg)
			}

			fc := &types.FolderConfig{
				FolderPath:     folderPath,
				ConfigResolver: types.NewMinimalConfigResolver(conf),
				Engine:         engine,
			}

			ctrl := gomock.NewController(t)
			folder := mock_types.NewMockFolder(ctrl)
			folder.EXPECT().Path().Return(folderPath).AnyTimes()
			folder.EXPECT().Name().Return("project").AnyTimes()
			folder.EXPECT().FolderConfigReadOnly().Return(fc).AnyTimes()
			folder.EXPECT().DisplayableIssueTypesFromConfig(gomock.Any()).
				Return(map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true}).AnyTimes()
			folder.EXPECT().IsDeltaFindingsEnabledFromConfig(gomock.Any()).Return(false).AnyTimes()
			folder.EXPECT().IssueViewOptionsFromConfig(gomock.Any()).Return(types.IssueViewOptions{}).AnyTimes()

			ff := &fakeFilteringFolder{MockFolder: folder, issues: nil}

			ws := mock_types.NewMockWorkspace(ctrl)
			ws.EXPECT().Folders().Return([]types.Folder{ff}).AnyTimes()
			ws.EXPECT().GetFolderTrust().Return([]types.Folder{ff}, nil).AnyTimes()

			var builder *TreeBuilder
			if tc.newBuilder != nil {
				builder = tc.newBuilder()
				builder.SetProductScanStates(allScansCompleteForFolder(folderPath))
			} else {
				builder = newBuilderWithCompletedScans()
			}
			builder.SetProductScanErrors(map[types.FilePath]map[product.Product]string{
				folderPath: {product.ProductCode: utils.ErrSnykCodeNotEnabled},
			})
			data := builder.BuildTree(ws)

			codeNode := findChildByProduct(data.Nodes, product.ProductCode)
			require.NotNil(t, codeNode)
			assert.Contains(t, codeNode.Tooltip, "disabled for your Snyk organization ("+tc.wantOrgInTooltip+", "+tc.wantSourcePhrase+")")
			assert.NotContains(t, codeNode.Tooltip, tc.wantNotSourcePhrase)
			assert.Contains(t, codeNode.Tooltip, "org admin")
		})
	}
}

func TestBuildTree_AllUntrusted_ShowsBannerAndDimmedFolderNode(t *testing.T) {
	ctrl := gomock.NewController(t)
	untrusted := mock_types.NewMockFolder(ctrl)
	untrusted.EXPECT().Path().Return(types.FilePath("/untrusted")).AnyTimes()
	untrusted.EXPECT().Name().Return("untrusted").AnyTimes()

	ws := mock_types.NewMockWorkspace(ctrl)
	ws.EXPECT().Folders().Return([]types.Folder{untrusted}).AnyTimes()
	ws.EXPECT().GetFolderTrust().Return(nil, []types.Folder{untrusted}).AnyTimes()

	data := newBuilderWithCompletedScans().BuildTree(ws)

	require.Len(t, data.Nodes, 2, "banner + the untrusted folder's dimmed node")
	banner := data.Nodes[0]
	assert.Equal(t, NodeTypeInfo, banner.Type)
	assert.Equal(t, "untrusted-folder", banner.InfoVariant)
	assert.Equal(t, []string{"/untrusted"}, banner.FolderPaths)
	assert.Contains(t, banner.Label, "You should only scan folders you trust")

	// Untrusted folder renders as a dimmed, non-expandable node: no children means
	// the template draws no chevron.
	node := data.Nodes[1]
	assert.Equal(t, NodeTypeFolder, node.Type)
	assert.Equal(t, "untrusted", node.Label)
	assert.True(t, node.Untrusted, "node must be flagged untrusted for dimming")
	assert.Empty(t, node.Children, "untrusted folder must have no children (no chevron)")
}

// TestBuildTree_MixedTrust_BannerPlusTrustedBody verifies the banner is prepended,
// lists only the untrusted folder, and that the untrusted folder is excluded from
// the scanned tree body while the trusted folder's products still render.
func TestBuildTree_MixedTrust_BannerPlusTrustedBody(t *testing.T) {
	ctrl := gomock.NewController(t)

	trustedIssue := testutil.NewMockIssueWithSeverity("oss-1", "/trusted/go.mod", types.High)
	trustedIssue.Product = product.ProductOpenSource
	trusted := mock_types.NewMockFolder(ctrl)
	trusted.EXPECT().Path().Return(types.FilePath("/trusted")).AnyTimes()
	trusted.EXPECT().Name().Return("trusted").AnyTimes()
	trusted.EXPECT().FolderConfigReadOnly().Return(nil).AnyTimes()
	trusted.EXPECT().DisplayableIssueTypesFromConfig(gomock.Any()).
		Return(map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true}).AnyTimes()
	trusted.EXPECT().IsDeltaFindingsEnabledFromConfig(gomock.Any()).Return(false).AnyTimes()
	trusted.EXPECT().IssueViewOptionsFromConfig(gomock.Any()).Return(types.IssueViewOptions{}).AnyTimes()
	trustedFF := &fakeFilteringFolder{MockFolder: trusted, issues: snyk.IssuesByFile{"/trusted/go.mod": {trustedIssue}}}

	untrusted := mock_types.NewMockFolder(ctrl)
	untrusted.EXPECT().Path().Return(types.FilePath("/untrusted")).AnyTimes()
	untrusted.EXPECT().Name().Return("untrusted").AnyTimes()

	ws := mock_types.NewMockWorkspace(ctrl)
	ws.EXPECT().Folders().Return([]types.Folder{trustedFF, untrusted}).AnyTimes()
	ws.EXPECT().GetFolderTrust().Return([]types.Folder{trustedFF}, []types.Folder{untrusted}).AnyTimes()

	data := newBuilderWithCompletedScans().BuildTree(ws)

	// Layout: banner, then the trusted folder's (expandable) root node, then the
	// untrusted folder's dimmed, non-expandable node.
	require.Len(t, data.Nodes, 3, "banner + trusted folder node + untrusted folder node")

	banner := data.Nodes[0]
	assert.Equal(t, "untrusted-folder", banner.InfoVariant, "banner must come first")
	assert.Equal(t, []string{"/untrusted"}, banner.FolderPaths, "banner lists only untrusted folders")

	// Regression (IDE-1882): the trusted folder must keep its own root node so the
	// user can tell projects apart.
	trustedNode := data.Nodes[1]
	assert.Equal(t, NodeTypeFolder, trustedNode.Type, "trusted folder must keep its root node")
	assert.Equal(t, "trusted", trustedNode.Label)
	assert.False(t, trustedNode.Untrusted)
	ossNode := findChildByProduct(trustedNode.Children, product.ProductOpenSource)
	require.NotNil(t, ossNode, "trusted folder's products should render under its root node")

	// The untrusted folder is shown dimmed and non-expandable (no children).
	untrustedNode := data.Nodes[2]
	assert.Equal(t, NodeTypeFolder, untrustedNode.Type)
	assert.Equal(t, "untrusted", untrustedNode.Label)
	assert.True(t, untrustedNode.Untrusted)
	assert.Empty(t, untrustedNode.Children, "untrusted folder must have no children (no chevron)")
}

// TestBuildTree_MultipleUntrustedFolders_BannerListsAllAndOneNodeEach verifies
// the builder handles 2+ untrusted folders correctly:
//   - the banner's FolderPaths slice contains every untrusted path (for the
//     per-folder Trust buttons in the template)
//   - buildUntrustedFolderNodes emits exactly one dimmed, non-expandable node
//     per folder in the same order they were returned by GetFolderTrust
//
// (IDE-1882)
func TestBuildTree_MultipleUntrustedFolders_BannerListsAllAndOneNodeEach(t *testing.T) {
	ctrl := gomock.NewController(t)

	u1 := mock_types.NewMockFolder(ctrl)
	u1.EXPECT().Path().Return(types.FilePath("/repo/alpha")).AnyTimes()
	u1.EXPECT().Name().Return("alpha").AnyTimes()

	u2 := mock_types.NewMockFolder(ctrl)
	u2.EXPECT().Path().Return(types.FilePath("/repo/beta")).AnyTimes()
	u2.EXPECT().Name().Return("beta").AnyTimes()

	u3 := mock_types.NewMockFolder(ctrl)
	u3.EXPECT().Path().Return(types.FilePath("/repo/gamma")).AnyTimes()
	u3.EXPECT().Name().Return("gamma").AnyTimes()

	ws := mock_types.NewMockWorkspace(ctrl)
	ws.EXPECT().Folders().Return([]types.Folder{u1, u2, u3}).AnyTimes()
	ws.EXPECT().GetFolderTrust().Return(nil, []types.Folder{u1, u2, u3}).AnyTimes()

	// NewTreeBuilder suffices — all folders are untrusted and bypass scan-state logic.
	data := newTestTreeBuilder().BuildTree(ws)

	// Layout: banner at index 0, then one dimmed node per folder in order.
	require.Len(t, data.Nodes, 4, "banner + one node per untrusted folder (3)")

	banner := data.Nodes[0]
	assert.Equal(t, NodeTypeInfo, banner.Type)
	assert.Equal(t, "untrusted-folder", banner.InfoVariant)
	// All three paths must appear in the banner so the template renders three Trust buttons.
	assert.Equal(t, []string{"/repo/alpha", "/repo/beta", "/repo/gamma"}, banner.FolderPaths,
		"banner FolderPaths must list all untrusted folders in order")

	// Each untrusted folder gets its own dimmed, non-expandable node in the same order.
	for i, want := range []struct{ label, path string }{
		{"alpha", "/repo/alpha"},
		{"beta", "/repo/beta"},
		{"gamma", "/repo/gamma"},
	} {
		node := data.Nodes[i+1]
		assert.Equal(t, NodeTypeFolder, node.Type, "node[%d] must be a folder node", i+1)
		assert.Equal(t, want.label, node.Label, "node[%d] label must match folder name", i+1)
		assert.True(t, node.Untrusted, "node[%d] must be flagged untrusted for dimming", i+1)
		assert.Empty(t, node.Children, "node[%d] must have no children (no chevron)", i+1)
		assert.Equal(t, types.FilePath(want.path), node.FilePath,
			"node[%d] must carry the correct folder path for future trust resolution", i+1)
	}
}

func TestBuildTree_EmptyProduct_ShowsCongratsInfoChild(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           snyk.IssuesByFile{},
		FilteredIssues:      snyk.IssuesByFile{},
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode, "empty product should still appear")

	// Scanner row shows just the ✅ tick with a "No issues found" tooltip.
	assert.Equal(t, "✅", ossNode.Description, "zero-issue scanner row should show only the tick")
	assert.Equal(t, "No issues found", ossNode.Tooltip)

	infoNodes := filterChildrenByType(ossNode.Children, NodeTypeInfo)
	congratsNode := findInfoNodeContaining(infoNodes, "No issues found")
	require.NotNil(t, congratsNode, "empty product should show congrats info child")
	// Child carries the plain text, without the tick (which is on the parent row).
	assert.NotContains(t, congratsNode.Label, "✅", "child info node should not repeat the tick emoji")
}

func TestBuildTree_AllIssuesFilteredOut_ShowsFilterAwareEmptyState(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Hardcoded Secret"}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           snyk.IssuesByFile{filePath: {issue}},
		FilteredIssues:      snyk.IssuesByFile{}, // active filters hide every issue
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	assert.Equal(t, "✅", codeNode.Description, "scanner with all issues filtered still shows the tick")

	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	require.NotNil(t, findInfoNodeContaining(infoNodes, "No issues found with these filters"),
		"child should explain the empty state is filter-driven")
}

func TestBuildTree_OssIssueLabel_PackageAtVersionTitle(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/package.json")

	issue := testutil.NewMockIssueWithSeverity("oss-1", filePath, types.High)
	issue.Product = product.ProductOpenSource
	issue.Range = types.Range{
		Start: types.Position{Line: 10, Character: 5},
		End:   types.Position{Line: 10, Character: 20},
	}
	issue.AdditionalData = snyk.OssIssueData{
		Key: "k1", Title: "Prototype Pollution", PackageName: "lodash", Version: "4.17.20",
	}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)
	fileNodes := filterChildrenByType(ossNode.Children, NodeTypeFile)
	require.GreaterOrEqual(t, len(fileNodes), 1)
	issueNodes := filterChildrenByType(fileNodes[0].Children, NodeTypeIssue)
	require.Equal(t, 1, len(issueNodes))
	assert.Equal(t, "lodash@4.17.20: Prototype Pollution [11, 6]", issueNodes[0].Label)
}

func TestBuildTree_CodeIssueLabel_TitleWithLineCol(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.Range = types.Range{
		Start: types.Position{Line: 41, Character: 9},
		End:   types.Position{Line: 41, Character: 30},
	}
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "SQL Injection"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNodes := filterChildrenByType(codeNode.Children, NodeTypeFile)
	require.GreaterOrEqual(t, len(fileNodes), 1)
	issueNodes := filterChildrenByType(fileNodes[0].Children, NodeTypeIssue)
	require.Equal(t, 1, len(issueNodes))
	assert.Equal(t, "SQL Injection [42, 10]", issueNodes[0].Label)
}

func TestBuildTree_OssFileDescription_SaysIssues(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/package.json")

	issue := testutil.NewMockIssueWithSeverity("oss-1", filePath, types.High)
	issue.Product = product.ProductOpenSource
	issue.AdditionalData = snyk.OssIssueData{Key: "k1", Title: "Vuln"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)
	fileNodes := filterChildrenByType(ossNode.Children, NodeTypeFile)
	require.GreaterOrEqual(t, len(fileNodes), 1)
	assert.Contains(t, fileNodes[0].Description, "issue")
	assert.NotContains(t, fileNodes[0].Description, "vulnerabilit")
}

func TestBuildTree_CodeFileDescription_SaysIssues(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Hardcoded Secret"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNodes := filterChildrenByType(codeNode.Children, NodeTypeFile)
	require.GreaterOrEqual(t, len(fileNodes), 1)
	assert.Contains(t, fileNodes[0].Description, "issue")
	assert.NotContains(t, fileNodes[0].Description, "vulnerabilit")
}

func TestBuildTree_ExpandState_DefaultsApplied(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	// Create more than maxAutoExpandIssues so file nodes stay collapsed by default.
	var issueList []types.Issue
	for i := 0; i < maxAutoExpandIssues+1; i++ {
		issue := testutil.NewMockIssueWithSeverity(fmt.Sprintf("code-%d", i), filePath, types.High)
		issue.Product = product.ProductCode
		issue.AdditionalData = &snyk.CodeIssueData{Key: fmt.Sprintf("k%d", i), Title: fmt.Sprintf("Issue %d", i)}
		issueList = append(issueList, issue)
	}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           snyk.IssuesByFile{filePath: issueList},
		FilteredIssues:      snyk.IssuesByFile{filePath: issueList},
	}})

	// Product nodes should be expanded by default
	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	assert.True(t, codeNode.Expanded, "product nodes should be expanded by default")

	// File nodes should be collapsed by default for large trees
	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.False(t, fileNode.Expanded, "file nodes should be collapsed by default for large trees")
}

func TestBuildTree_ExpandState_OverridesApplied(t *testing.T) {
	es := NewExpandState()
	builder := newBuilderWithCompletedScans(es)

	filePath := types.FilePath("/project/main.go")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductCode
	issue.Severity = types.High
	issue.AdditionalData = &snyk.CodeIssueData{Key: "key-1", Title: "SQL Injection"}

	// Override: collapse the product node, expand the file node
	es.Set("product:/project:Snyk Code", false)
	es.Set("file:Snyk Code:/project/main.go", true)

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           snyk.IssuesByFile{filePath: {issue}},
		FilteredIssues:      snyk.IssuesByFile{filePath: {issue}},
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	assert.False(t, codeNode.Expanded, "product should be collapsed per override")

	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.True(t, fileNode.Expanded, "file should be expanded per override")
}

func TestBuildTree_NodeIDs_AreDeterministic(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductCode
	issue.Severity = types.High
	issue.AdditionalData = &snyk.CodeIssueData{Key: "key-1", Title: "SQL Injection"}

	folderData := []FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           snyk.IssuesByFile{filePath: {issue}},
		FilteredIssues:      snyk.IssuesByFile{filePath: {issue}},
	}}

	data1 := builder.BuildTreeFromFolderData(folderData)
	data2 := builder.BuildTreeFromFolderData(folderData)

	ids1 := collectAllIDs(data1.Nodes)
	ids2 := collectAllIDs(data2.Nodes)

	require.Equal(t, len(ids1), len(ids2), "both builds should produce the same number of nodes")
	assert.Equal(t, ids1, ids2, "node IDs should be identical across rebuilds")
	for _, id := range ids1 {
		assert.NotEmpty(t, id, "no node should have an empty ID")
	}
}

func TestBuildTree_NodeIDs_MultiRoot_AreDeterministic(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath1 := types.FilePath("/project-a/main.go")
	issue1 := testutil.NewMockIssue("issue-1", filePath1)
	issue1.Product = product.ProductOpenSource

	filePath2 := types.FilePath("/project-b/app.go")
	issue2 := testutil.NewMockIssue("issue-2", filePath2)
	issue2.Product = product.ProductOpenSource

	folderData := []FolderData{
		{
			FolderPath: "/project-a", FolderName: "project-a",
			SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
			AllIssues:           snyk.IssuesByFile{filePath1: {issue1}},
			FilteredIssues:      snyk.IssuesByFile{filePath1: {issue1}},
		},
		{
			FolderPath: "/project-b", FolderName: "project-b",
			SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
			AllIssues:           snyk.IssuesByFile{filePath2: {issue2}},
			FilteredIssues:      snyk.IssuesByFile{filePath2: {issue2}},
		},
	}

	data1 := builder.BuildTreeFromFolderData(folderData)
	data2 := builder.BuildTreeFromFolderData(folderData)

	ids1 := collectAllIDs(data1.Nodes)
	ids2 := collectAllIDs(data2.Nodes)

	assert.Equal(t, ids1, ids2, "multi-root node IDs should be identical across rebuilds")
}

// collectAllIDs traverses the tree and returns all node IDs in order.
func collectAllIDs(nodes []TreeNode) []string {
	var ids []string
	for _, n := range nodes {
		ids = append(ids, n.ID)
		ids = append(ids, collectAllIDs(n.Children)...)
	}
	return ids
}

// helper to find a child by label
// helper to find a product node by product type
func findChildByProduct(nodes []TreeNode, p product.Product) *TreeNode {
	for i := range nodes {
		if nodes[i].Type == NodeTypeProduct && nodes[i].Product == p {
			return &nodes[i]
		}
	}
	return nil
}

// helper to find an info node containing a substring
func findInfoNodeContaining(nodes []TreeNode, substr string) *TreeNode {
	for i := range nodes {
		if nodes[i].Type == NodeTypeInfo && containsIgnoreCase(nodes[i].Label, substr) {
			return &nodes[i]
		}
	}
	return nil
}

func containsIgnoreCase(s, substr string) bool {
	return len(s) >= len(substr) &&
		(strings.Contains(strings.ToLower(s), strings.ToLower(substr)))
}

// helper to find a child by type
func findChildByType(nodes []TreeNode, nodeType NodeType) *TreeNode {
	for i := range nodes {
		if nodes[i].Type == nodeType {
			return &nodes[i]
		}
	}
	return nil
}

func TestBuildTree_ProductDescription_OmitsZeroSeverityCounts(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "XSS"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	assert.NotContains(t, codeNode.Description, "0 critical", "should not show 0-count severities")
	assert.NotContains(t, codeNode.Description, "0 medium", "should not show 0-count severities")
	assert.NotContains(t, codeNode.Description, "0 low", "should not show 0-count severities")
	assert.Contains(t, codeNode.Description, "1 high", "should show non-zero severity count")
}

func TestBuildTree_SmallTree_FileNodesAutoExpanded(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "XSS"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	// With only 1 issue (below threshold), file nodes should auto-expand
	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.True(t, fileNode.Expanded, "file nodes should auto-expand when total issues <= threshold")
}

func TestBuildTree_SmallTree_UserCollapse_Preserved(t *testing.T) {
	es := NewExpandState()
	builder := newBuilderWithCompletedScans(es)
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "XSS"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	// User explicitly collapsed this file node
	es.Set("file:Snyk Code:/project/main.go", false)

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	// Even though total issues is small, user override should win
	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.False(t, fileNode.Expanded, "user collapse override must be preserved even for small trees")
}

func TestBuildTree_ThresholdCrossing_PreservesAutoExpandedFileNodes(t *testing.T) {
	es := NewExpandState()

	// First render: small tree (1 issue, below threshold) → file node auto-expands
	filePath := types.FilePath("/project/main.go")
	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "XSS"}

	smallIssues := snyk.IssuesByFile{filePath: {issue}}

	builder1 := newBuilderWithCompletedScans(es)
	data1 := builder1.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           smallIssues, FilteredIssues: smallIssues,
	}})

	codeNode1 := findChildByProduct(data1.Nodes, product.ProductCode)
	require.NotNil(t, codeNode1)
	fileNode1 := findChildByType(codeNode1.Children, NodeTypeFile)
	require.NotNil(t, fileNode1)
	assert.True(t, fileNode1.Expanded, "first render: file node should be auto-expanded for small tree")

	// Second render: add many issues crossing the threshold (> maxAutoExpandIssues)
	// Auto-expand state was persisted, so the file node should NOT spontaneously collapse.
	var bigIssues []types.Issue
	for i := 0; i < maxAutoExpandIssues+10; i++ {
		mi := testutil.NewMockIssueWithSeverity(fmt.Sprintf("code-%d", i), filePath, types.Medium)
		mi.Product = product.ProductCode
		mi.AdditionalData = &snyk.CodeIssueData{Key: fmt.Sprintf("k%d", i), Title: fmt.Sprintf("Issue %d", i)}
		bigIssues = append(bigIssues, mi)
	}
	bigIssuesByFile := snyk.IssuesByFile{filePath: bigIssues}

	builder2 := newBuilderWithCompletedScans(es)
	data2 := builder2.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           bigIssuesByFile, FilteredIssues: bigIssuesByFile,
	}})

	codeNode2 := findChildByProduct(data2.Nodes, product.ProductCode)
	require.NotNil(t, codeNode2)
	fileNode2 := findChildByType(codeNode2.Children, NodeTypeFile)
	require.NotNil(t, fileNode2)
	assert.True(t, fileNode2.Expanded, "second render: file node should remain expanded because it was auto-expanded previously")
}

func TestBuildTree_AutoExpandDefersWritesToExpandState(t *testing.T) {
	es := NewExpandState()
	builder := newBuilderWithCompletedScans(es)
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("code-1", filePath, types.High)
	issue.Product = product.ProductCode
	issue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "XSS"}
	issues := snyk.IssuesByFile{filePath: {issue}}

	fileNodeID := "file:Snyk Code:/project/main.go"

	// Before build: expand state should have no entry for the file node
	_, hasBefore := es.Get(fileNodeID)
	assert.False(t, hasBefore, "expand state should not contain auto-expand entry before build")

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	// After build: file node should be expanded in the output
	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.True(t, fileNode.Expanded, "auto-expanded file node should be expanded in tree output")

	// After build: expand state should now contain the persisted auto-expand decision
	expanded, hasAfter := es.Get(fileNodeID)
	assert.True(t, hasAfter, "expand state should contain auto-expand entry after build completes")
	assert.True(t, expanded, "auto-expand entry should be true")
}

func TestBuildTree_ProductNode_ScanningDescription_NoIssues(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	builder.SetProductScanStates(map[types.FilePath]map[product.Product]bool{
		"/project": {product.ProductCode: true},
	})

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           nil, FilteredIssues: nil,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	assert.Equal(t, "- Scanning...", codeNode.Description, "product node with scan in progress and 0 issues should show Scanning...")
}

func TestBuildTree_ProductNode_ScanningDescription_WithIssues(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	issue := testutil.NewMockIssueWithSeverity("oss-1", filePath, types.High)
	issue.Product = product.ProductOpenSource
	issue.AdditionalData = &snyk.OssIssueData{Key: "k1", Title: "Vuln", PackageName: "pkg", Version: "1.0"}

	issues := snyk.IssuesByFile{filePath: {issue}}

	builder.SetProductScanStates(map[types.FilePath]map[product.Product]bool{
		"/project": {product.ProductOpenSource: true},
	})

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           issues, FilteredIssues: issues,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)
	assert.Contains(t, ossNode.Description, "(scanning...)", "product node with scan in progress and existing issues should append (scanning...)")
	assert.Contains(t, ossNode.Description, "1 high", "should still show severity breakdown")
}

func TestBuildTree_ProductNode_ScanError_ShowsErrorSuffix(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	builder.SetProductScanErrors(map[types.FilePath]map[product.Product]string{
		"/project": {product.ProductOpenSource: "dependency graph failed"},
	})

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:           nil, FilteredIssues: nil,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)
	assert.Equal(t, "- (scan failed)", ossNode.Description, "unknown scan errors should use generic scan failed suffix")
	assert.Equal(t, "dependency graph failed", ossNode.ErrorMessage, "product node should carry the full error message")
}

func TestBuildTree_DisabledScanner_TooltipVariesByReason(t *testing.T) {
	t.Run("disabled in plugin settings", func(t *testing.T) {
		builder := newBuilderWithCompletedScans()
		// Code is absent from SupportedIssueTypes → disabled via the settings toggle.
		data := builder.BuildTreeFromFolderData([]FolderData{{
			FolderPath: "/project", FolderName: "project",
			SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		}})

		codeNode := findChildByProduct(data.Nodes, product.ProductCode)
		require.NotNil(t, codeNode)
		assert.Contains(t, codeNode.Tooltip, "disabled in Snyk plugin settings")
		assert.Contains(t, codeNode.Tooltip, "gear icon")
	})

	t.Run("disabled at the organization", func(t *testing.T) {
		const existingCodeTooltip = "Code Security is disabled for your Snyk organization. Contact your org admin if you expected it to be available."
		const existingSecretsTooltip = "Secrets is disabled for your Snyk organization. Contact your org admin if you expected it to be available."

		tests := []struct {
			name                  string
			product               product.Product
			issueType             product.FilterableIssueType
			disabledErrMsg        string
			organization          string
			organizationSetByUser bool
			wantExact             string
			wantContains          []string
			wantNotContains       []string
		}{
			{
				name:           "Code without organization keeps existing text",
				product:        product.ProductCode,
				issueType:      product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg: utils.ErrSnykCodeNotEnabled,
				wantExact:      existingCodeTooltip,
			},
			{
				name:           "Secrets without organization keeps existing text",
				product:        product.ProductSecrets,
				issueType:      product.FilterableIssueTypeSecrets,
				disabledErrMsg: utils.ErrSnykSecretsNotEnabled,
				wantExact:      existingSecretsTooltip,
			},
			{
				name:                  "Code with auto-selected organization names it",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "my-auto-org",
				organizationSetByUser: false,
				wantContains: []string{
					"disabled for your Snyk organization (my-auto-org, auto-selected)",
					"org admin",
					"Snyk plugin settings",
				},
				wantNotContains: []string{"ID ", "chosen in settings"},
			},
			{
				name:                  "Code with organization chosen in settings names it",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "my-settings-org",
				organizationSetByUser: true,
				wantContains: []string{
					"disabled for your Snyk organization (my-settings-org, chosen in settings)",
					"org admin",
					"Snyk plugin settings",
				},
				wantNotContains: []string{"ID ", "auto-selected"},
			},
			{
				name:                  "Code with an organization known only by its ID labels it as an ID",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b",
				organizationSetByUser: false,
				wantExact:             "Code Security is disabled for your Snyk organization (ID 6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b, auto-selected). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
			{
				name:                  "Code with an organization ID chosen in settings labels it as an ID",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "6F1C2B9E-3A4D-4E5F-8A7B-9C0D1E2F3A4B",
				organizationSetByUser: true,
				wantExact:             "Code Security is disabled for your Snyk organization (ID 6F1C2B9E-3A4D-4E5F-8A7B-9C0D1E2F3A4B, chosen in settings). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
			{
				name:           "Code with whitespace-only organization keeps existing text",
				product:        product.ProductCode,
				issueType:      product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg: utils.ErrSnykCodeNotEnabled,
				organization:   "   ",
				wantExact:      existingCodeTooltip,
			},
			{
				name:                  "Code with whitespace-padded canonical UUID trims and labels it as an ID",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          " 6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b ",
				organizationSetByUser: false,
				wantExact:             "Code Security is disabled for your Snyk organization (ID 6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b, auto-selected). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
			{
				name:                  "Code with 32-char hex slug does not label it as an ID",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "deadbeefdeadbeefdeadbeefdeadbeef",
				organizationSetByUser: false,
				wantExact:             "Code Security is disabled for your Snyk organization (deadbeefdeadbeefdeadbeefdeadbeef, auto-selected). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
			{
				name:                  "Code with braced 38-char UUID string does not label it as an ID",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "{6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b}",
				organizationSetByUser: false,
				wantExact:             "Code Security is disabled for your Snyk organization ({6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b}, auto-selected). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
			{
				name:                  "Code with URN 45-char UUID string does not label it as an ID",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "urn:uuid:6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b",
				organizationSetByUser: false,
				wantExact:             "Code Security is disabled for your Snyk organization (urn:uuid:6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b, auto-selected). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
			{
				name:                  "Code with 36-char non-UUID organization name does not label it as an ID",
				product:               product.ProductCode,
				issueType:             product.FilterableIssueTypeCodeSecurity,
				disabledErrMsg:        utils.ErrSnykCodeNotEnabled,
				organization:          "organization-name-with-36-characters",
				organizationSetByUser: false,
				wantExact:             "Code Security is disabled for your Snyk organization (organization-name-with-36-characters, auto-selected). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
			{
				name:                  "Secrets with auto-selected organization names it",
				product:               product.ProductSecrets,
				issueType:             product.FilterableIssueTypeSecrets,
				disabledErrMsg:        utils.ErrSnykSecretsNotEnabled,
				organization:          "secrets-auto-org",
				organizationSetByUser: false,
				wantContains: []string{
					"disabled for your Snyk organization (secrets-auto-org, auto-selected)",
					"org admin",
					"Snyk plugin settings",
				},
				wantNotContains: []string{"ID ", "chosen in settings"},
			},
			{
				name:                  "Secrets with organization chosen in settings names it",
				product:               product.ProductSecrets,
				issueType:             product.FilterableIssueTypeSecrets,
				disabledErrMsg:        utils.ErrSnykSecretsNotEnabled,
				organization:          "secrets-settings-org",
				organizationSetByUser: true,
				wantContains: []string{
					"disabled for your Snyk organization (secrets-settings-org, chosen in settings)",
					"org admin",
					"Snyk plugin settings",
				},
				wantNotContains: []string{"ID ", "auto-selected"},
			},
			{
				name:                  "Secrets with an organization known only by its ID labels it as an ID",
				product:               product.ProductSecrets,
				issueType:             product.FilterableIssueTypeSecrets,
				disabledErrMsg:        utils.ErrSnykSecretsNotEnabled,
				organization:          "6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b",
				organizationSetByUser: false,
				wantExact:             "Secrets is disabled for your Snyk organization (ID 6f1c2b9e-3a4d-4e5f-8a7b-9c0d1e2f3a4b, auto-selected). If that is not the organization you expected, change it in the Snyk plugin settings. Otherwise contact your org admin if you expected it to be available.",
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				builder := newBuilderWithCompletedScans()
				builder.SetProductScanErrors(map[types.FilePath]map[product.Product]string{
					"/project": {tt.product: tt.disabledErrMsg},
				})
				data := builder.BuildTreeFromFolderData([]FolderData{{
					FolderPath: "/project", FolderName: "project",
					SupportedIssueTypes:   map[product.FilterableIssueType]bool{tt.issueType: true},
					Organization:          tt.organization,
					OrganizationSetByUser: tt.organizationSetByUser,
				}})

				productNode := findChildByProduct(data.Nodes, tt.product)
				require.NotNil(t, productNode)
				if tt.wantExact != "" {
					assert.Equal(t, tt.wantExact, productNode.Tooltip)
				}
				for _, s := range tt.wantContains {
					assert.Contains(t, productNode.Tooltip, s)
				}
				for _, s := range tt.wantNotContains {
					assert.NotContains(t, productNode.Tooltip, s)
				}
			})
		}
	})

	t.Run("disabled for this folder reuses the settings message", func(t *testing.T) {
		// Folder config is part of plugin settings, so a folder-level disable shows
		// the same tooltip as the product toggle being off.
		builder := newBuilderWithCompletedScans()
		builder.SetProductScanErrors(map[types.FilePath]map[product.Product]string{
			"/project": {product.ProductOpenSource: utils.ErrSnykOssNotEnabledForFolder},
		})
		data := builder.BuildTreeFromFolderData([]FolderData{{
			FolderPath: "/project", FolderName: "project",
			SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		}})

		ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
		require.NotNil(t, ossNode)
		assert.Contains(t, ossNode.Tooltip, "disabled in Snyk plugin settings")
		assert.Contains(t, ossNode.Tooltip, "gear icon")
	})

	t.Run("genuine scan failure keeps the generic hint", func(t *testing.T) {
		builder := newBuilderWithCompletedScans()
		builder.SetProductScanErrors(map[types.FilePath]map[product.Product]string{
			"/project": {product.ProductOpenSource: "dependency graph failed"},
		})
		data := builder.BuildTreeFromFolderData([]FolderData{{
			FolderPath: "/project", FolderName: "project",
			SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		}})

		ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
		require.NotNil(t, ossNode)
		assert.Contains(t, ossNode.Tooltip, "couldn't be scanned")
		assert.Contains(t, ossNode.Tooltip, "Click for details")
	})
}

func TestBuildTree_ProductNode_ScanError_UsesErrorCatalogTreeSuffix(t *testing.T) {
	cases := []struct {
		errMsg     string
		wantInDesc string
		product    product.Product
		issueType  product.FilterableIssueType
	}{
		{utils.ErrSnykCodeNotEnabled, "(disabled at Snyk)", product.ProductOpenSource, product.FilterableIssueTypeOpenSource},
		{utils.ErrSnykSecretsNotEnabled, "(disabled at Snyk)", product.ProductSecrets, product.FilterableIssueTypeSecrets},
		{utils.ErrNoReferenceBranch, "(no reference branch)", product.ProductOpenSource, product.FilterableIssueTypeOpenSource},
		{utils.ErrBaseBranchNotFound, "(base branch not found)", product.ProductOpenSource, product.FilterableIssueTypeOpenSource},
		{utils.ErrNotGitRepo, "(not a git repository)", product.ProductOpenSource, product.FilterableIssueTypeOpenSource},
		{utils.ErrNoRepo, "(repository not found)", product.ProductOpenSource, product.FilterableIssueTypeOpenSource},
	}
	for _, tc := range cases {
		t.Run(tc.errMsg, func(t *testing.T) {
			builder := newBuilderWithCompletedScans()
			builder.SetProductScanErrors(map[types.FilePath]map[product.Product]string{
				"/project": {tc.product: tc.errMsg},
			})

			data := builder.BuildTreeFromFolderData([]FolderData{{
				FolderPath: "/project", FolderName: "project",
				SupportedIssueTypes: map[product.FilterableIssueType]bool{tc.issueType: true},
				AllIssues:           nil, FilteredIssues: nil,
			}})

			productNode := findChildByProduct(data.Nodes, tc.product)
			require.NotNil(t, productNode)
			assert.Contains(t, productNode.Description, tc.wantInDesc)
			assert.NotContains(t, productNode.Description, "(scan failed)", "catalogued errors should not use generic scan failed label")
			assert.Equal(t, tc.errMsg, productNode.ErrorMessage)
		})
	}
}

func TestBuildTree_ProductNode_ScanError_NoIssueChildren(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	builder.SetProductScanErrors(map[types.FilePath]map[product.Product]string{
		"/project": {product.ProductCode: "analysis error"},
	})

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:           nil, FilteredIssues: nil,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)

	// Should not have info children like "No issues found" or "X issues"
	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	for _, n := range infoNodes {
		assert.NotContains(t, n.Label, "No issues found", "errored product should not show 'No issues found'")
	}
}

func TestBuildTree_SingleFolder_DeltaEnabled_FolderNodeShowsBaseBranch(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		DeltaEnabled:        true,
		BaseBranch:          "main",
		LocalBranches:       []string{"main", "develop", "feature-x"},
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
	}})

	require.Equal(t, 1, len(data.Nodes))
	folderNode := data.Nodes[0]
	assert.Equal(t, NodeTypeFolder, folderNode.Type)
	assert.Contains(t, folderNode.Description, "main", "folder node description should show base branch")
}

func TestBuildTree_SingleFolder_DeltaEnabled_FolderNodeCarriesBranchData(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		DeltaEnabled:        true,
		BaseBranch:          "main",
		LocalBranches:       []string{"main", "develop", "feature-x"},
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
	}})

	require.Equal(t, 1, len(data.Nodes))
	folderNode := data.Nodes[0]
	assert.Equal(t, "main", folderNode.BaseBranch, "folder node should carry BaseBranch")
	assert.Equal(t, []string{"main", "develop", "feature-x"}, folderNode.LocalBranches, "folder node should carry LocalBranches")
	assert.True(t, folderNode.DeltaEnabled, "folder node should carry DeltaEnabled")
}

func TestBuildTree_SingleFolder_DeltaEnabled_NoReference_DescriptionPointsToPicker(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		DeltaEnabled:        true,
		BaseBranch:          "",
		LocalBranches:       nil,
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
	}})

	require.Equal(t, 1, len(data.Nodes))
	folderNode := data.Nodes[0]
	assert.Equal(t, "base: none, click to pick", folderNode.Description)
	assert.Empty(t, folderNode.BaseBranch)
}

func TestBuildTree_SingleFolder_DeltaEnabled_ReferenceFolderPath_ShowsInDescription(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		DeltaEnabled:        true,
		ReferenceFolderPath: "/other/project",
		LocalBranches:       []string{"main", "develop"},
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
	}})

	require.Equal(t, 1, len(data.Nodes))
	folderNode := data.Nodes[0]
	assert.Contains(t, folderNode.Description, "/other/project", "folder node description should show reference folder path")
	assert.Equal(t, "/other/project", folderNode.ReferenceFolderPath, "folder node should carry ReferenceFolderPath")
	assert.Empty(t, folderNode.BaseBranch, "base branch should be empty when reference folder is set")
}

func TestBuildTree_SingleFolder_DeltaEnabled_BothSet_ReferenceFolderTakesPrecedence(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		DeltaEnabled:        true,
		BaseBranch:          "main",
		ReferenceFolderPath: "/other/project",
		LocalBranches:       []string{"main", "develop"},
		SupportedIssueTypes: map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
	}})

	require.Equal(t, 1, len(data.Nodes))
	folderNode := data.Nodes[0]
	assert.Contains(t, folderNode.Description, "/other/project")
	assert.NotContains(t, folderNode.Description, "main")
}

// --- Info node: issue view options awareness ---

func TestBuildTree_ConsistentIgnoresEnabled_IgnoredDisabled_ZeroFiltered_ShowsFilterAwareEmpty(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	ignoredIssue := testutil.NewMockIssueWithIgnored("ign-1", filePath, true)
	ignoredIssue.Product = product.ProductCode
	ignoredIssue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Ignored XSS"}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes:      map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:                snyk.IssuesByFile{filePath: {ignoredIssue}},
		FilteredIssues:           snyk.IssuesByFile{},
		IssueViewOptions:         types.NewIssueViewOptions(true, false),
		ConsistentIgnoresEnabled: true,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)

	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	require.NotNil(t, findInfoNodeContaining(infoNodes, "No issues found with these filters"),
		"filter-hidden empty state should explain filters are active")
	assert.Nil(t, findInfoNodeContaining(infoNodes, "Adjust your settings"),
		"redundant 'Adjust your settings' hint should no longer be shown")
}

func TestBuildTree_ConsistentIgnoresEnabled_OpenDisabled_ZeroFiltered_ShowsFilterAwareEmpty(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	openIssue := testutil.NewMockIssue("open-1", filePath)
	openIssue.Product = product.ProductOpenSource

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes:      map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:                snyk.IssuesByFile{filePath: {openIssue}},
		FilteredIssues:           snyk.IssuesByFile{},
		IssueViewOptions:         types.NewIssueViewOptions(false, true),
		ConsistentIgnoresEnabled: true,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)

	infoNodes := filterChildrenByType(ossNode.Children, NodeTypeInfo)
	require.NotNil(t, findInfoNodeContaining(infoNodes, "No issues found with these filters"),
		"filter-hidden empty state should explain filters are active")
	assert.Nil(t, findInfoNodeContaining(infoNodes, "Adjust your settings"),
		"redundant 'Adjust your settings' hint should no longer be shown")
}

func TestBuildTree_ConsistentIgnoresDisabled_NoHint(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes:      map[product.FilterableIssueType]bool{product.FilterableIssueTypeOpenSource: true},
		AllIssues:                snyk.IssuesByFile{},
		FilteredIssues:           snyk.IssuesByFile{},
		IssueViewOptions:         types.NewIssueViewOptions(true, false),
		ConsistentIgnoresEnabled: false,
	}})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)

	infoNodes := filterChildrenByType(ossNode.Children, NodeTypeInfo)
	hintNode := findInfoNodeContaining(infoNodes, "Adjust")
	assert.Nil(t, hintNode, "should not show hint when consistent ignores is disabled")

	congratsNode := findInfoNodeContaining(infoNodes, "No issues found")
	require.NotNil(t, congratsNode, "should show congrats when consistent ignores is disabled")
}

func TestBuildTree_ConsistentIgnoresEnabled_OpenAndIgnoredIssues_ShowsBreakdown(t *testing.T) {
	builder := newBuilderWithCompletedScans()
	filePath := types.FilePath("/project/main.go")

	openIssue := testutil.NewMockIssue("open-1", filePath)
	openIssue.Product = product.ProductCode
	openIssue.AdditionalData = &snyk.CodeIssueData{Key: "k1", Title: "Open XSS"}

	ignoredIssue := testutil.NewMockIssueWithIgnored("ign-1", filePath, true)
	ignoredIssue.Product = product.ProductCode
	ignoredIssue.AdditionalData = &snyk.CodeIssueData{Key: "k2", Title: "Ignored SQLi"}

	issues := snyk.IssuesByFile{filePath: {openIssue, ignoredIssue}}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes:      map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:                issues,
		FilteredIssues:           issues,
		IssueViewOptions:         types.NewIssueViewOptions(true, true),
		ConsistentIgnoresEnabled: true,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)

	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	countNode := findInfoNodeContaining(infoNodes, "open issue")
	require.NotNil(t, countNode, "should show open/ignored breakdown")
	assert.Contains(t, countNode.Label, "1 open issue")
	assert.Contains(t, countNode.Label, "1 ignored issue")
}

func TestBuildTree_ConsistentIgnoresEnabled_OnlyOpenShown_ZeroOpen_ShowsCongratsNoOpen(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes:      map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true},
		AllIssues:                snyk.IssuesByFile{},
		FilteredIssues:           snyk.IssuesByFile{},
		IssueViewOptions:         types.NewIssueViewOptions(true, false),
		ConsistentIgnoresEnabled: true,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)

	infoNodes := filterChildrenByType(codeNode.Children, NodeTypeInfo)
	congratsNode := findInfoNodeContaining(infoNodes, "No open issues found")
	require.NotNil(t, congratsNode, "should show 'no open issues' when only open is shown and there are 0 open issues")
}

func TestBuildTree_SecretsProduct_IsEmittedAsProductNode(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/config.yml")
	issue := testutil.NewMockIssue("secret-1", filePath)
	issue.Product = product.ProductSecrets
	issue.Severity = types.High

	issues := snyk.IssuesByFile{filePath: {issue}}
	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeSecrets: true,
	}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues,
		FilteredIssues:      issues,
	}})

	secretsNode := findChildByProduct(data.Nodes, product.ProductSecrets)
	require.NotNil(t, secretsNode, "should have Secrets product node")
	assert.Equal(t, NodeTypeProduct, secretsNode.Type)
	assert.Equal(t, product.ProductSecrets, secretsNode.Product)
	assert.Equal(t, "Secrets", secretsNode.Label)

	fileNode := findChildByType(secretsNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode, "should have a file node under Secrets")
	assert.Contains(t, fileNode.Label, "config.yml")

	issueNodes := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 1, len(issueNodes))
	assert.Equal(t, types.High, issueNodes[0].Severity)
}

func TestBuildTree_CodeSameFingerprint_NotGrouped(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.cs")
	// Two distinct Code findings that happen to share a structural fingerprint
	// must each render as their own issue node — Code fingerprints are not
	// per-finding identities, so they must not be grouped like Secrets.
	fingerprint := testutil.SastFingerprint()

	loc1 := testutil.NewMockIssue("code-sqli-1", filePath)
	loc1.Product = product.ProductCode
	loc1.Severity = types.High
	loc1.Fingerprint = fingerprint
	loc1.ContentRoot = "/project"
	loc1.Range = types.Range{Start: types.Position{Line: 9, Character: 4}, End: types.Position{Line: 9, Character: 24}}
	loc1.AdditionalData = &snyk.CodeIssueData{Key: "key-loc1", Title: "SQL Injection"}

	loc2 := testutil.NewMockIssue("code-sqli-2", filePath)
	loc2.Product = product.ProductCode
	loc2.Severity = types.High
	loc2.Fingerprint = fingerprint
	loc2.ContentRoot = "/project"
	loc2.Range = types.Range{Start: types.Position{Line: 24, Character: 0}, End: types.Position{Line: 24, Character: 20}}
	loc2.AdditionalData = &snyk.CodeIssueData{Key: "key-loc2", Title: "SQL Injection"}

	issues := snyk.IssuesByFile{filePath: {loc1, loc2}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues,
		FilteredIssues:      issues,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)

	issueNodes := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 2, len(issueNodes), "Code: same-fingerprint findings must each be their own issue node")
	for _, n := range issueNodes {
		assert.Empty(t, filterChildrenByType(n.Children, NodeTypeLocation), "Code issue nodes must not have location children")
	}
}

func TestBuildTree_DifferentFingerprints_NoGrouping(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/main.go")

	issue1 := testutil.NewMockIssue("code-1", filePath)
	issue1.Product = product.ProductCode
	issue1.Severity = types.High
	issue1.Fingerprint = testutil.SastFingerprint()
	issue1.Range = types.Range{Start: types.Position{Line: 9, Character: 4}}
	issue1.AdditionalData = &snyk.CodeIssueData{Key: "key-1", Title: "XSS"}

	issue2 := testutil.NewMockIssue("code-2", filePath)
	issue2.Product = product.ProductCode
	issue2.Severity = types.Medium
	issue2.Fingerprint = testutil.SastFingerprint()
	issue2.Range = types.Range{Start: types.Position{Line: 20, Character: 0}}
	issue2.AdditionalData = &snyk.CodeIssueData{Key: "key-2", Title: "SQL Injection"}

	issues := snyk.IssuesByFile{filePath: {issue1, issue2}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeCodeSecurity: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues,
		FilteredIssues:      issues,
	}})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)

	issueNodes := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 2, len(issueNodes), "different fingerprints should produce separate issue nodes")
	for _, n := range issueNodes {
		assert.Empty(t, filterChildrenByType(n.Children, NodeTypeLocation), "single-fingerprint issues should have no location children")
	}
}

func TestBuildTree_SecretsMultiLocation_AddsLocationChildren(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/config.yml")
	fingerprint := testutil.Sha256Fingerprint()

	loc1 := testutil.NewMockIssue("aws-access-token", filePath)
	loc1.Product = product.ProductSecrets
	loc1.Severity = types.High
	loc1.Fingerprint = fingerprint
	loc1.ContentRoot = "/project"
	loc1.Range = types.Range{Start: types.Position{Line: 9, Character: 4}, End: types.Position{Line: 9, Character: 24}}
	loc1.AdditionalData = snyk.SecretsIssueData{Key: "key-loc1", Title: "AWS Access Token", LocationsCount: 2}

	loc2 := testutil.NewMockIssue("aws-access-token", filePath)
	loc2.Product = product.ProductSecrets
	loc2.Severity = types.High
	loc2.Fingerprint = fingerprint
	loc2.ContentRoot = "/project"
	loc2.Range = types.Range{Start: types.Position{Line: 24, Character: 0}, End: types.Position{Line: 24, Character: 20}}
	loc2.AdditionalData = snyk.SecretsIssueData{Key: "key-loc2", Title: "AWS Access Token", LocationsCount: 2}

	issues := snyk.IssuesByFile{filePath: {loc1, loc2}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeSecrets: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues,
		FilteredIssues:      issues,
	}})

	secretsNode := findChildByProduct(data.Nodes, product.ProductSecrets)
	require.NotNil(t, secretsNode)
	fileNode := findChildByType(secretsNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)

	issueNodes := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 1, len(issueNodes), "same-fingerprint issues should be grouped into one issue node")

	issueNode := issueNodes[0]
	assert.Equal(t, "AWS Access Token", issueNode.Label, "label should have no range suffix")
	assert.Equal(t, fingerprint, issueNode.ID[len("issue:"):], "issue node ID should use fingerprint")

	locNodes := filterChildrenByType(issueNode.Children, NodeTypeLocation)
	require.Equal(t, 2, len(locNodes), "should have 2 location children")
	assert.Equal(t, "Line 10, Column 5", locNodes[0].Label)
	assert.Equal(t, "Line 25, Column 1", locNodes[1].Label)
	assert.Empty(t, locNodes[0].Description)
	assert.Equal(t, NodeTypeLocation, locNodes[0].Type)
	assert.Equal(t, "key-loc1", locNodes[0].IssueID)
	assert.Equal(t, "key-loc2", locNodes[1].IssueID)
}

func TestBuildTree_SecretsSingleLocation_NoLocationChildren(t *testing.T) {
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/config.yml")
	issue := testutil.NewMockIssue("aws-access-token", filePath)
	issue.Product = product.ProductSecrets
	issue.Severity = types.High
	issue.Fingerprint = testutil.Sha256Fingerprint()
	issue.Range = types.Range{Start: types.Position{Line: 4, Character: 0}, End: types.Position{Line: 4, Character: 10}}
	issue.AdditionalData = snyk.SecretsIssueData{Key: "key-single", Title: "AWS Access Token", LocationsCount: 1}

	issues := snyk.IssuesByFile{filePath: {issue}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeSecrets: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath:          "/project",
		FolderName:          "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues,
		FilteredIssues:      issues,
	}})

	secretsNode := findChildByProduct(data.Nodes, product.ProductSecrets)
	require.NotNil(t, secretsNode)
	fileNode := findChildByType(secretsNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)

	issueNodes := filterChildrenByType(fileNode.Children, NodeTypeIssue)
	require.Equal(t, 1, len(issueNodes))
	assert.Contains(t, issueNodes[0].Label, "AWS Access Token")
	assert.Contains(t, issueNodes[0].Label, "[5, 1]", "single-location label should include range suffix")
	assert.Empty(t, filterChildrenByType(issueNodes[0].Children, NodeTypeLocation), "should have no location children")
}

// allScansCompleteForFolder returns a per-folder ProductScanStates map where all products
// have completed scanning for the given folder.
func allScansCompleteForFolder(folderPath types.FilePath) map[types.FilePath]map[product.Product]bool {
	return map[types.FilePath]map[product.Product]bool{
		folderPath: {
			product.ProductOpenSource:           false,
			product.ProductCode:                 false,
			product.ProductInfrastructureAsCode: false,
			product.ProductSecrets:              false,
		},
	}
}

// newTestTreeBuilder returns a TreeBuilder with a nop logger for unit tests.
func newTestTreeBuilder(opts ...*ExpandState) *TreeBuilder {
	nop := zerolog.Nop()
	return NewTreeBuilder(&nop, opts...)
}

// newBuilderWithCompletedScans creates a TreeBuilder with all product scans marked as complete
// for the default "/project" folder used in tests.
func newBuilderWithCompletedScans(opts ...*ExpandState) *TreeBuilder {
	b := newTestTreeBuilder(opts...)
	b.SetProductScanStates(allScansCompleteForFolder("/project"))
	return b
}

// helper to filter children by type
func TestBuildIssueNodes_NilAdditionalData_NoPanic(t *testing.T) {
	testutil.UnitTest(t)
	builder := newTestTreeBuilder()

	issueWithNilAD := &snyk.Issue{
		ID:               "nil-ad-issue",
		AffectedFilePath: "/project/main.go",
		Product:          product.ProductCode,
		Severity:         types.High,
		AdditionalData:   nil,
		Message:          "Test issue with nil additional data",
	}

	assert.NotPanics(t, func() {
		nodes := builder.buildIssueNodes([]types.Issue{issueWithNilAD})
		require.Len(t, nodes, 1)
		assert.Contains(t, nodes[0].Label, "Test issue with nil additional data")
	})
}

func TestBuildFileNodes_OSSWithKnownPM_FileIconContainsPMSVG(t *testing.T) {
	filePath := types.FilePath("/project/package.json")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductOpenSource
	issue.Severity = types.High
	issue.AdditionalData = &snyk.OssIssueData{
		Key:            "key-1",
		Title:          "Lodash Vulnerability",
		PackageManager: "npm",
		PackageName:    "lodash",
		Version:        "4.17.15",
	}

	issuesByFile := snyk.IssuesByFile{filePath: []types.Issue{issue}}
	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeOpenSource: true,
	}

	builder := newBuilderWithCompletedScans()
	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issuesByFile,
			FilteredIssues:      issuesByFile,
		},
	})

	ossNode := findChildByProduct(data.Nodes, product.ProductOpenSource)
	require.NotNil(t, ossNode)
	fileNode := findChildByType(ossNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.Contains(t, fileNode.FileIconHTML, "<svg", "OSS file node with known PM should contain inline SVG icon")
}

func TestBuildFileNodes_CodeProduct_FileIconEmpty(t *testing.T) {
	filePath := types.FilePath("/project/src/main.go")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductCode
	issue.Severity = types.High
	issue.AdditionalData = &snyk.CodeIssueData{
		Key:   "key-1",
		Title: "SQL Injection",
	}

	issuesByFile := snyk.IssuesByFile{filePath: []types.Issue{issue}}
	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeCodeSecurity: true,
	}

	builder := newBuilderWithCompletedScans()
	data := builder.BuildTreeFromFolderData([]FolderData{
		{
			FolderPath:          "/project",
			FolderName:          "project",
			SupportedIssueTypes: supportedTypes,
			AllIssues:           issuesByFile,
			FilteredIssues:      issuesByFile,
		},
	})

	codeNode := findChildByProduct(data.Nodes, product.ProductCode)
	require.NotNil(t, codeNode)
	fileNode := findChildByType(codeNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.Empty(t, fileNode.FileIconHTML, "non-OSS file nodes should not have a file icon")
}

func TestBuildFileNodes_IaCProduct_FileIconEmpty(t *testing.T) {
	filePath := types.FilePath("/project/main.tf")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductInfrastructureAsCode
	issue.Severity = types.Medium
	issue.AdditionalData = snyk.IaCIssueData{Key: "k1", Title: "Misconfiguration"}

	issuesByFile := snyk.IssuesByFile{filePath: []types.Issue{issue}}
	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeInfrastructureAsCode: true,
	}

	builder := newBuilderWithCompletedScans()
	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issuesByFile,
		FilteredIssues:      issuesByFile,
	}})

	iacNode := findChildByProduct(data.Nodes, product.ProductInfrastructureAsCode)
	require.NotNil(t, iacNode)
	fileNode := findChildByType(iacNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.Empty(t, fileNode.FileIconHTML, "non-OSS file nodes should not have a file icon")
}

func TestBuildFileNodes_SecretsProduct_FileIconEmpty(t *testing.T) {
	filePath := types.FilePath("/project/.env")
	issue := testutil.NewMockIssue("issue-1", filePath)
	issue.Product = product.ProductSecrets
	issue.Severity = types.High
	issue.AdditionalData = snyk.SecretsIssueData{Key: "k1", Title: "Exposed secret"}

	issuesByFile := snyk.IssuesByFile{filePath: []types.Issue{issue}}
	supportedTypes := map[product.FilterableIssueType]bool{
		product.FilterableIssueTypeSecrets: true,
	}

	builder := newBuilderWithCompletedScans()
	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issuesByFile,
		FilteredIssues:      issuesByFile,
	}})

	secretsNode := findChildByProduct(data.Nodes, product.ProductSecrets)
	require.NotNil(t, secretsNode)
	fileNode := findChildByType(secretsNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.Empty(t, fileNode.FileIconHTML, "non-OSS file nodes should not have a file icon")
}

func TestDeduplicateByFingerprint_Secrets_CollapsesSharedFingerprint(t *testing.T) {
	testutil.UnitTest(t)
	filePath := types.FilePath("/project/config.yml")
	sharedFp := testutil.Sha256Fingerprint()

	issue1 := testutil.NewMockIssue("loc1", filePath)
	issue1.Product = product.ProductSecrets
	issue1.Fingerprint = sharedFp
	issue2 := testutil.NewMockIssue("loc2", filePath)
	issue2.Product = product.ProductSecrets
	issue2.Fingerprint = sharedFp
	issue3 := testutil.NewMockIssue("loc3", filePath)
	issue3.Product = product.ProductSecrets
	issue3.Fingerprint = testutil.Sha256Fingerprint()

	result := types.DeduplicateByFingerprint([]types.Issue{issue1, issue2, issue3})
	assert.Equal(t, 2, len(result), "Secrets: 2 unique fingerprints → 2 representative issues")
}

func TestDeduplicateByFingerprint_NonSecrets_KeepsEachInstance(t *testing.T) {
	testutil.UnitTest(t)
	filePath := types.FilePath("/project/main.cs")
	sharedFp := testutil.SastFingerprint()

	// Two distinct Code findings that happen to share a structural fingerprint
	// must each remain their own issue.
	issue1 := testutil.NewMockIssue("loc1", filePath)
	issue1.Product = product.ProductCode
	issue1.Fingerprint = sharedFp
	issue2 := testutil.NewMockIssue("loc2", filePath)
	issue2.Product = product.ProductCode
	issue2.Fingerprint = sharedFp
	issue3 := testutil.NewMockIssue("loc3", filePath)
	issue3.Product = product.ProductCode
	issue3.Fingerprint = testutil.SastFingerprint()

	result := types.DeduplicateByFingerprint([]types.Issue{issue1, issue2, issue3})
	assert.Equal(t, 3, len(result), "Code: shared fingerprint must not collapse distinct findings")
}

func TestDeduplicateByFingerprint_EmptyFingerprintTreatedAsUnique(t *testing.T) {
	testutil.UnitTest(t)
	filePath := types.FilePath("/project/main.go")

	issue1 := testutil.NewMockIssue("a", filePath)
	issue1.Fingerprint = ""
	issue2 := testutil.NewMockIssue("b", filePath)
	issue2.Fingerprint = ""

	result := types.DeduplicateByFingerprint([]types.Issue{issue1, issue2})
	assert.Equal(t, 2, len(result), "empty fingerprints are treated as unique")
}

func TestComputeIssueStats_SinglePass(t *testing.T) {
	testutil.UnitTest(t)
	filePath := types.FilePath("/project/secrets.yaml")

	secretsFp := testutil.Sha256Fingerprint()
	issue1 := testutil.NewMockIssue("loc1", filePath)
	issue1.Fingerprint = secretsFp
	issue1.Product = product.ProductSecrets
	issue1.Severity = types.Critical
	issue1.IsIgnored = false

	issue2 := testutil.NewMockIssue("loc2", filePath)
	issue2.Fingerprint = secretsFp
	issue2.Product = product.ProductSecrets
	issue2.Severity = types.Critical
	issue2.IsIgnored = true

	issue3 := testutil.NewMockIssue("loc3", filePath)
	issue3.Fingerprint = testutil.SastFingerprint()
	issue3.Product = product.ProductCode
	issue3.Severity = types.High
	issue3.AdditionalData = snyk.CodeIssueData{HasAIFix: true}
	issue3.IsIgnored = false

	issue4 := testutil.NewMockIssue("loc4", filePath)
	issue4.Fingerprint = ""
	issue4.Severity = types.Medium
	issue4.IsIgnored = true

	stats := computeIssueStats([]types.Issue{issue1, issue2, issue3, issue4})

	assert.Equal(t, 3, len(stats.uniqueIssues), "fp-1 deduped → 3 unique")
	assert.Equal(t, 1, stats.severityCounts.Critical, "1 critical (fp-1 deduped)")
	assert.Equal(t, 1, stats.severityCounts.High, "1 high")
	assert.Equal(t, 1, stats.severityCounts.Medium, "1 medium")
	assert.Equal(t, 0, stats.severityCounts.Low, "0 low")
	assert.Equal(t, 1, stats.fixableCount, "only issue3 is fixable")
	assert.Equal(t, 1, stats.ignoredCount, "only issue4 is ignored (issue2 was deduped)")
}

func TestBuildTree_SecretsMultiLocation_ProductCountIsUniqueIssues(t *testing.T) {
	testutil.UnitTest(t)
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/config.yml")
	fingerprint := testutil.Sha256Fingerprint()

	loc1 := testutil.NewMockIssue("aws-token", filePath)
	loc1.Product = product.ProductSecrets
	loc1.Severity = types.High
	loc1.Fingerprint = fingerprint
	loc1.AdditionalData = snyk.SecretsIssueData{Key: "k1", Title: "AWS Access Token", LocationsCount: 2}

	loc2 := testutil.NewMockIssue("aws-token", filePath)
	loc2.Product = product.ProductSecrets
	loc2.Severity = types.High
	loc2.Fingerprint = fingerprint
	loc2.AdditionalData = snyk.SecretsIssueData{Key: "k2", Title: "AWS Access Token", LocationsCount: 2}

	issues := snyk.IssuesByFile{filePath: {loc1, loc2}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeSecrets: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues, FilteredIssues: issues,
	}})

	secretsNode := findChildByProduct(data.Nodes, product.ProductSecrets)
	require.NotNil(t, secretsNode)
	assert.Equal(t, 1, secretsNode.IssueCount, "2 locations with same fingerprint = 1 unique issue")
	assert.Contains(t, secretsNode.Description, "1 issue", "product description should say '1 issue'")
	assert.Equal(t, 1, secretsNode.SeverityCounts.High, "severity should count 1 high, not 2")
}

func TestBuildTree_SecretsMultiLocation_FileCountIsUniqueIssues(t *testing.T) {
	testutil.UnitTest(t)
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/config.yml")
	fingerprint := testutil.Sha256Fingerprint()

	loc1 := testutil.NewMockIssue("aws-token", filePath)
	loc1.Product = product.ProductSecrets
	loc1.Severity = types.High
	loc1.Fingerprint = fingerprint
	loc1.AdditionalData = snyk.SecretsIssueData{Key: "k1", Title: "AWS Access Token", LocationsCount: 2}

	loc2 := testutil.NewMockIssue("aws-token", filePath)
	loc2.Product = product.ProductSecrets
	loc2.Severity = types.High
	loc2.Fingerprint = fingerprint
	loc2.AdditionalData = snyk.SecretsIssueData{Key: "k2", Title: "AWS Access Token", LocationsCount: 2}

	issues := snyk.IssuesByFile{filePath: {loc1, loc2}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeSecrets: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues, FilteredIssues: issues,
	}})

	secretsNode := findChildByProduct(data.Nodes, product.ProductSecrets)
	require.NotNil(t, secretsNode)
	fileNode := findChildByType(secretsNode.Children, NodeTypeFile)
	require.NotNil(t, fileNode)
	assert.Equal(t, 1, fileNode.IssueCount, "file node should count 1 unique issue, not 2 locations")
	assert.Contains(t, fileNode.Description, "1 issue", "file description should say '1 issue'")
}

func TestBuildTree_SecretsMultiLocation_GlobalTotalCountsUniqueIssues(t *testing.T) {
	testutil.UnitTest(t)
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/config.yml")
	fingerprint := testutil.Sha256Fingerprint()

	loc1 := testutil.NewMockIssue("aws-token", filePath)
	loc1.Product = product.ProductSecrets
	loc1.Severity = types.High
	loc1.Fingerprint = fingerprint
	loc1.AdditionalData = snyk.SecretsIssueData{Key: "k1", Title: "AWS Access Token", LocationsCount: 4}

	loc2 := testutil.NewMockIssue("aws-token", filePath)
	loc2.Product = product.ProductSecrets
	loc2.Severity = types.High
	loc2.Fingerprint = fingerprint
	loc2.AdditionalData = snyk.SecretsIssueData{Key: "k2", Title: "AWS Access Token", LocationsCount: 4}

	loc3 := testutil.NewMockIssue("aws-token", filePath)
	loc3.Product = product.ProductSecrets
	loc3.Severity = types.High
	loc3.Fingerprint = fingerprint
	loc3.AdditionalData = snyk.SecretsIssueData{Key: "k3", Title: "AWS Access Token", LocationsCount: 4}

	loc4 := testutil.NewMockIssue("aws-token", filePath)
	loc4.Product = product.ProductSecrets
	loc4.Severity = types.High
	loc4.Fingerprint = fingerprint
	loc4.AdditionalData = snyk.SecretsIssueData{Key: "k4", Title: "AWS Access Token", LocationsCount: 4}

	issues := snyk.IssuesByFile{filePath: {loc1, loc2, loc3, loc4}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeSecrets: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues, FilteredIssues: issues,
	}})

	assert.Equal(t, 1, data.TotalIssues, "4 locations under 1 fingerprint = 1 unique issue in global total")
}

func TestBuildTree_SecretsMultiLocation_InfoNodeCountsUniqueIssues(t *testing.T) {
	testutil.UnitTest(t)
	builder := newBuilderWithCompletedScans()

	filePath := types.FilePath("/project/config.yml")
	fingerprint := testutil.Sha256Fingerprint()

	loc1 := testutil.NewMockIssue("aws-token", filePath)
	loc1.Product = product.ProductSecrets
	loc1.Severity = types.High
	loc1.Fingerprint = fingerprint
	loc1.AdditionalData = snyk.SecretsIssueData{Key: "k1", Title: "AWS Access Token", LocationsCount: 2}

	loc2 := testutil.NewMockIssue("aws-token", filePath)
	loc2.Product = product.ProductSecrets
	loc2.Severity = types.High
	loc2.Fingerprint = fingerprint
	loc2.AdditionalData = snyk.SecretsIssueData{Key: "k2", Title: "AWS Access Token", LocationsCount: 2}

	issues := snyk.IssuesByFile{filePath: {loc1, loc2}}
	supportedTypes := map[product.FilterableIssueType]bool{product.FilterableIssueTypeSecrets: true}

	data := builder.BuildTreeFromFolderData([]FolderData{{
		FolderPath: "/project", FolderName: "project",
		SupportedIssueTypes: supportedTypes,
		AllIssues:           issues, FilteredIssues: issues,
	}})

	secretsNode := findChildByProduct(data.Nodes, product.ProductSecrets)
	require.NotNil(t, secretsNode)

	infoNodes := filterChildrenByType(secretsNode.Children, NodeTypeInfo)
	require.NotEmpty(t, infoNodes)
	assert.Contains(t, infoNodes[0].Label, "1 issue", "info node should say '1 issue', not '2 issues'")
}

func filterChildrenByType(nodes []TreeNode, nodeType NodeType) []TreeNode {
	var result []TreeNode
	for _, n := range nodes {
		if n.Type == nodeType {
			result = append(result, n)
		}
	}
	return result
}
