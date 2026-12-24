package main

import (
	"fmt"
	"go/ast"
	"io/fs"
	"os"
	"path/filepath"
)

// ForceNew extraction for terraform-provider-kubernetes, terraform-provider-helm
// and terraform-provider-cloudflare.
//
//   - Kubernetes keeps most resources on SDKv2, registered in provider.go as
//     `"kubernetes_pod_v1": resourceKubernetesPodV1()`, the same literal-map
//     shape azurerm uses, so collectAzurermUntyped reads it. Nested metadata
//     and spec blocks are built by helper functions, which are followed. Newer
//     resources are Plugin Framework ones under internal/framework/provider,
//     named in their Metadata method; their shared blocks live in the common
//     package, which version 2 does not have.
//   - Helm has a single resource, helm_release: a Framework one, or an SDKv2 one
//     registered in provider.go in version 2.
//   - Cloudflare v5 is generated Framework code: one package per resource under
//     internal/services, each with a Metadata method and a ResourceSchema
//     function. Version 4 is mostly SDKv2, in internal/sdkv2provider, with a few
//     Framework resources in internal/framework/service.

func extractForceNewKubernetes(sourceRoot string) (*forceNewIndex, error) {
	index := newForceNewIndex()

	sdkPackage, err := parsePackage(filepath.Join(sourceRoot, "kubernetes"))
	if err != nil {
		return nil, fmt.Errorf("parsing the kubernetes package: %w", err)
	}
	sdkPackage.followSchemaHelpers = true
	sdkPackage.kubernetesMetadata = true
	collectAzurermUntyped(sdkPackage, nil, index)

	frameworkRoot := filepath.Join(sourceRoot, "internal", "framework", "provider")
	helpers := map[string]*packageIndex{}
	commonDirectory := filepath.Join(frameworkRoot, "common")
	if isDirectory(commonDirectory) {
		commonPackage, err := parsePackage(commonDirectory)
		if err != nil {
			return nil, fmt.Errorf("parsing the framework common package: %w", err)
		}
		helpers["common"] = commonPackage
	}
	err = forEachPackage(frameworkRoot, func(servicePackage *packageIndex) {
		servicePackage.helperPackages = helpers
		servicePackage.kubernetesMetadata = true
		collectTypeNameFrameworkResources(servicePackage, "kubernetes", index)
	})
	return index, err
}

func extractForceNewHelm(sourceRoot string) (*forceNewIndex, error) {
	index := newForceNewIndex()
	helmPackage, err := parsePackage(filepath.Join(sourceRoot, "helm"))
	if err != nil {
		return nil, fmt.Errorf("parsing the helm package: %w", err)
	}
	helmPackage.helperPackages = map[string]*packageIndex{}
	collectAzurermUntyped(helmPackage, nil, index)
	collectTypeNameFrameworkResources(helmPackage, "helm", index)
	return index, nil
}

func extractForceNewCloudflare(sourceRoot string) (*forceNewIndex, error) {
	index := newForceNewIndex()
	helpers := map[string]*packageIndex{}
	frameworkRoot := filepath.Join(sourceRoot, "internal", "services")
	sdkDirectory := filepath.Join(sourceRoot, "internal", "sdkv2provider")
	if isDirectory(sdkDirectory) {
		sdkPackage, err := parsePackage(sdkDirectory)
		if err != nil {
			return nil, fmt.Errorf("parsing the sdkv2provider package: %w", err)
		}
		// Arguments are often named by a constant: consts.ZoneIDSchemaKey.
		constants, err := parsePackage(filepath.Join(sourceRoot, "internal", "consts"))
		if err != nil {
			return nil, fmt.Errorf("parsing the consts package: %w", err)
		}
		helpers["consts"] = constants
		sdkPackage.helperPackages = helpers
		sdkPackage.followSchemaHelpers = true
		collectAzurermUntyped(sdkPackage, nil, index)
		frameworkRoot = filepath.Join(sourceRoot, "internal", "framework", "service")
	}
	err := forEachPackage(frameworkRoot, func(servicePackage *packageIndex) {
		servicePackage.helperPackages = helpers
		collectTypeNameFrameworkResources(servicePackage, "cloudflare", index)
	})
	return index, err
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// forEachPackage parses every directory under root that holds Go files and
// passes it to visit. A directory that does not parse is a coverage gap,
// reported and skipped.
func forEachPackage(root string, visit func(*packageIndex)) error {
	if _, err := os.Stat(root); err != nil {
		return fmt.Errorf("reading %s: %w", root, err)
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}
		if base := entry.Name(); base == "testdata" || base == "migration" || base == "migrations" {
			return filepath.SkipDir
		}
		servicePackage, err := parsePackage(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "forcenew-extractor: skipping %s: %v\n", path, err)
			return nil
		}
		if len(servicePackage.files) > 0 {
			visit(servicePackage)
		}
		return nil
	})
}

// kubernetesMetadataHelpers are the Kubernetes provider functions that build a
// resource's metadata block, and the ForceNew arguments each one declares. The
// block is assembled at run time (`fields := metadataFields(...)`, then
// `fields["namespace"] = &schema.Schema{ForceNew: true, ...}`), which a static
// walk of schema literals cannot follow, so the result is written out here from
// kubernetes/schema_metadata.go. An argument a resource does not have, such as
// generate_name on a resource that is not generatable, is dropped when the pack
// is built against the provider schema.
var kubernetesMetadataHelpers = map[string][]string{
	"metadataSchema":                     {"name", "generate_name"},
	"metadataSchemaForceNew":             {"name", "generate_name"},
	"metadataSchemaRBAC":                 {"name", "generate_name", "namespace"},
	"namespacedMetadataSchema":           {"name", "generate_name", "namespace"},
	"namespacedMetadataSchemaIsTemplate": {"name", "generate_name", "namespace"},
}

// addKubernetesMetadata records the metadata arguments a recognised helper call
// declares as ForceNew, and reports whether the attribute was such a call.
func addKubernetesMetadata(expression ast.Expr, path, attributeName, resourceType string, index *forceNewIndex) bool {
	call, ok := expression.(*ast.CallExpr)
	if !ok {
		return false
	}
	if wrapper, ok := call.Fun.(*ast.Ident); ok && wrapper.Name == "metadataSchemaForceNew" && len(call.Args) == 1 {
		// metadataSchemaForceNew(metadataSchema(...)) also makes the block
		// itself ForceNew.
		index.add(resourceType, path, attributeName)
		return addKubernetesMetadata(call.Args[0], path, attributeName, resourceType, index)
	}
	function, ok := call.Fun.(*ast.Ident)
	if !ok {
		return false
	}
	arguments, ok := kubernetesMetadataHelpers[function.Name]
	if !ok {
		return false
	}
	childPath := attributeName
	if path != "" {
		childPath = path + "." + attributeName
	}
	for _, argument := range arguments {
		index.add(resourceType, childPath, argument)
	}
	return true
}

// nestedSchemaFromHelper resolves `Elem: &schema.Resource{Schema: helper(...)}`
// to the map literal the same-package helper returns.
func nestedSchemaFromHelper(expression ast.Expr, servicePackage *packageIndex) *ast.CompositeLit {
	literal := asStructLit(expression)
	if literal == nil || !isSchemaSelector(literal.Type, "Resource") {
		return nil
	}
	for _, element := range literal.Elts {
		entry, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if identifier, ok := entry.Key.(*ast.Ident); ok && identifier.Name == "Schema" {
			return resolveSchemaMapExpr(entry.Value, servicePackage)
		}
	}
	return nil
}

// kubernetesFrameworkMetadataHelpers is the Plugin Framework counterpart of
// kubernetesMetadataHelpers, written out from
// internal/framework/provider/common/metadata_schema.go, where the attributes
// map is also assembled at run time.
var kubernetesFrameworkMetadataHelpers = map[string][]string{
	"MetadataSchema":           {"name", "generate_name"},
	"NamespacedMetadataSchema": {"name", "generate_name", "namespace"},
	"MetadataSchemaRBAC":       {"name", "generate_name", "namespace"},
}

// addKubernetesFrameworkMetadata records the arguments of a
// `common.MetadataSchema(...)` block that require replacement, and reports
// whether the value was such a call.
func addKubernetesFrameworkMetadata(expression ast.Expr, path, blockName, resourceType string, index *forceNewIndex) bool {
	call, ok := expression.(*ast.CallExpr)
	if !ok {
		return false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if packageName, ok := selector.X.(*ast.Ident); !ok || packageName.Name != "common" {
		return false
	}
	arguments, ok := kubernetesFrameworkMetadataHelpers[selector.Sel.Name]
	if !ok {
		return false
	}
	childPath := blockName
	if path != "" {
		childPath = path + "." + blockName
	}
	for _, argument := range arguments {
		index.add(resourceType, childPath, argument)
	}
	return true
}

// localSchemaVariable resolves `Schema: fields` where the constructor first
// wrote `fields := persistentVolumeClaimFields()`, to the map literal the helper
// returns. Arguments the constructor adds to the map afterwards
// (`fields["wait_until_bound"] = ...`) are not read.
func localSchemaVariable(function *ast.FuncDecl, expression ast.Expr, servicePackage *packageIndex) *ast.CompositeLit {
	variable, ok := expression.(*ast.Ident)
	if !ok || function.Body == nil {
		return nil
	}
	var result *ast.CompositeLit
	ast.Inspect(function.Body, func(n ast.Node) bool {
		if result != nil {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		target, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || target.Name != variable.Name {
			return true
		}
		result = resolveSchemaMapExpr(assign.Rhs[0], servicePackage)
		return false
	})
	return result
}
