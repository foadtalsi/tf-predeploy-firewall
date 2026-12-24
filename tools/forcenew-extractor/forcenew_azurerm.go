package main

import (
	"fmt"
	"go/ast"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ForceNew extraction for terraform-provider-azurerm.
//
// The AWS extractor keys on `@SDKResource("aws_x")` doc annotations, which
// are an AWS-provider convention. azurerm names its resources two other
// ways, both structural rather than comment-based:
//
//   - Untyped (pluginsdk, wrapping SDKv2): each service package's
//     registration.go returns a literal
//     `map[string]*pluginsdk.Resource{"azurerm_x": resourceX()}` — the map
//     entry is the only place the resource type string and its schema
//     function meet.
//   - Typed (internal/sdk): a resource is a struct whose
//     `ResourceType() string` method returns "azurerm_x" and whose
//     `Arguments() map[string]*pluginsdk.Schema` method returns the schema.
//
// The schema literals themselves are SDKv2 shapes under another package
// name, so once a (type, schema-map) pair is found, the shared
// walkSDKSchemaMap does the rest — pluginsdk.Schema carries the same
// `ForceNew: true` field, and isSchemaSelector accepts both package names.
//
// Until 5.10 every resource of a service lived in the service's own directory.
// Since then each one moves to a package of its own, such as
// internal/services/dns/resources/dns_zone, so every directory below a service
// is read.
func extractForceNewAzurerm(sourceRoot string) (*forceNewIndex, error) {
	serviceRoot := filepath.Join(sourceRoot, "internal", "services")
	packages, err := parseAzurermPackages(serviceRoot)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", serviceRoot, err)
	}

	index := newForceNewIndex()
	for _, servicePackage := range packages {
		collectAzurermUntyped(servicePackage, packages, index)
		collectAzurermTyped(servicePackage, index)
	}
	return index, nil
}

// parseAzurermPackages parses every directory below internal/services, keyed by
// its slash-separated path from there: "dns" or "dns/resources/dns_zone".
func parseAzurermPackages(serviceRoot string) (map[string]*packageIndex, error) {
	packages := map[string]*packageIndex{}
	err := filepath.WalkDir(serviceRoot, func(directory string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() || directory == serviceRoot {
			return nil
		}
		// Schemas of earlier releases, kept to upgrade old state files.
		if entry.Name() == "migration" {
			return filepath.SkipDir
		}
		servicePackage, err := parsePackage(directory)
		if err != nil {
			fmt.Fprintf(os.Stderr, "forcenew-extractor: skipping %s: %v\n", directory, err)
			return nil
		}
		relativePath, err := filepath.Rel(serviceRoot, directory)
		if err != nil {
			return err
		}
		packages[filepath.ToSlash(relativePath)] = servicePackage
		return nil
	})
	return packages, err
}

// registeredFunction finds the function a registration entry calls, and the
// package holding it: `resourceX()` in the same package, or
// `dns_a_record.RegisterResource()` in a package the file imports.
func registeredFunction(call *ast.CallExpr, file *ast.File, servicePackage *packageIndex, packages map[string]*packageIndex) (*ast.FuncDecl, *packageIndex) {
	switch called := call.Fun.(type) {
	case *ast.Ident:
		return servicePackage.funcs[called.Name], servicePackage
	case *ast.SelectorExpr:
		packageName, ok := called.X.(*ast.Ident)
		if !ok {
			return nil, nil
		}
		imported := packages[importedServicePath(file, packageName.Name)]
		if imported == nil {
			return nil, nil
		}
		return imported.funcs[called.Sel.Name], imported
	}
	return nil, nil
}

// importedServicePath returns the path below internal/services of the package a
// file imports under a name, or "" when it imports none.
func importedServicePath(file *ast.File, packageName string) string {
	for _, imported := range file.Imports {
		importPath, ok := basicString(imported.Path)
		if !ok {
			continue
		}
		name := path.Base(importPath)
		if imported.Name != nil {
			name = imported.Name.Name
		}
		if name != packageName {
			continue
		}
		if _, servicePath, found := strings.Cut(importPath, "/internal/services/"); found {
			return servicePath
		}
	}
	return ""
}

// collectAzurermUntyped finds every `"azurerm_x": resourceX()` entry in a
// package's pluginsdk.Resource registration maps and walks the schema each
// named function returns.
func collectAzurermUntyped(servicePackage *packageIndex, packages map[string]*packageIndex, index *forceNewIndex) {
	for _, f := range servicePackage.files {
		ast.Inspect(f, func(n ast.Node) bool {
			// Data sources have the same type names and nothing to replace.
			switch v := n.(type) {
			case *ast.FuncDecl:
				if v.Name.Name == "SupportedDataSources" {
					return false
				}
			case *ast.KeyValueExpr:
				if expressionName(v.Key) == "DataSourcesMap" {
					return false
				}
			}
			literal, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			mt, ok := literal.Type.(*ast.MapType)
			if !ok {
				return true
			}
			// map[string]*pluginsdk.Resource — the registration shape.
			if key, ok := mt.Key.(*ast.Ident); !ok || key.Name != "string" {
				return true
			}
			if !isSchemaSelector(mt.Value, "Resource") {
				return true
			}

			for _, element := range literal.Elts {
				entry, ok := element.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				resourceType, ok := basicString(entry.Key)
				if !ok {
					continue
				}
				call, ok := entry.Value.(*ast.CallExpr)
				if !ok {
					continue
				}
				function, functionPackage := registeredFunction(call, f, servicePackage, packages)
				if function == nil {
					continue
				}

				index.SDKResourcesSeen++
				schemaMap := resolveSDKSchemaMap(function, functionPackage)
				if schemaMap == nil {
					continue
				}
				index.SDKResourcesResolved++
				walkSDKSchemaMap(schemaMap, "", resourceType, functionPackage, nil, index)
				index.recordInPlace(resourceType, uncertainNames(functionPackage, function))
			}
			return true
		})
	}
}

// collectAzurermTyped pairs each receiver type's ResourceType() string with
// its Arguments() schema map.
func collectAzurermTyped(servicePackage *packageIndex, index *forceNewIndex) {
	for receiverType, methods := range servicePackage.methods {
		resourceTypeMethod, ok := methods["ResourceType"]
		if !ok {
			continue
		}
		resourceType := returnedString(resourceTypeMethod)
		if resourceType == "" {
			continue
		}
		// Named like the resource it reads, with nothing to replace.
		if strings.HasSuffix(receiverType, "DataSource") {
			continue
		}

		args, ok := methods["Arguments"]
		if !ok {
			continue
		}

		index.FrameworkSeen++
		schemaMap := findSchemaMapLit(args)
		if schemaMap == nil {
			continue
		}
		index.FrameworkResolved++
		walkSDKSchemaMap(schemaMap, "", resourceType, servicePackage, nil, index)
		index.recordInPlace(resourceType, uncertainNames(servicePackage, args, methods["CustomizeDiff"]))
	}
}

// returnedString extracts the string a niladic method returns, for
// `func (r XResource) ResourceType() string { return "azurerm_x" }`.
// Anything more dynamic returns "" and the resource is counted as a gap.
func returnedString(function *ast.FuncDecl) string {
	if function.Body == nil {
		return ""
	}
	var out string
	ast.Inspect(function.Body, func(n ast.Node) bool {
		returnStatement, ok := n.(*ast.ReturnStmt)
		if !ok || len(returnStatement.Results) != 1 || out != "" {
			return true
		}
		if s, ok := basicString(returnStatement.Results[0]); ok {
			out = s
		}
		return true
	})
	return out
}
