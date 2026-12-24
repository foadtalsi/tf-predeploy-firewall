package main

import (
	"go/ast"
	"strings"
)

// Plugin Framework resources that name themselves in a Metadata method:
//
//	func (r *ZoneResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
//		resp.TypeName = req.ProviderTypeName + "_zone"
//	}
//
// This is how the Kubernetes, Helm and Cloudflare providers name their Framework
// resources; AWS uses doc annotations instead (see collectFrameworkResources).
// The schema is read from the same receiver's Schema method, either assigned
// inline (`resp.Schema = schema.Schema{...}`) or returned by a same-package
// function (`resp.Schema = ResourceSchema(ctx)`, the shape Cloudflare's
// generated code uses).

// collectTypeNameFrameworkResources walks every Framework resource in one
// package whose Metadata method appends a suffix to ProviderTypeName.
// providerName is what ProviderTypeName holds at run time ("cloudflare").
func collectTypeNameFrameworkResources(servicePackage *packageIndex, providerName string, index *forceNewIndex) {
	for receiverType, methods := range servicePackage.methods {
		metadata, ok := methods["Metadata"]
		if !ok || !takesRequestFrom(metadata, "resource") {
			continue
		}
		suffix := typeNameSuffix(metadata)
		if suffix == "" {
			continue
		}
		resourceType := providerName + suffix
		_ = receiverType

		index.FrameworkSeen++
		schemaMethod, ok := methods["Schema"]
		if !ok || schemaMethod.Body == nil {
			continue
		}
		schemaLit := frameworkSchemaLit(schemaMethod)
		if schemaLit == nil {
			schemaLit = frameworkSchemaFromCall(schemaMethod, servicePackage)
		}
		if schemaLit == nil {
			continue
		}
		index.FrameworkResolved++
		walkFrameworkBlock(schemaLit, "", resourceType, servicePackage, nil, index)
		index.recordInPlace(resourceType, uncertainNames(servicePackage, schemaMethod, methods["ModifyPlan"]))
	}
}

// takesRequestFrom reports whether a method's second parameter is a request
// type from the given framework package: resource.MetadataRequest for a
// resource, as opposed to datasource.MetadataRequest for a data source, whose
// schema has no replacement semantics.
func takesRequestFrom(function *ast.FuncDecl, packageName string) bool {
	if function.Type.Params == nil || len(function.Type.Params.List) < 2 {
		return false
	}
	selector, ok := function.Type.Params.List[1].Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	identifier, ok := selector.X.(*ast.Ident)
	return ok && identifier.Name == packageName
}

// typeNameSuffix returns "_zone" for `resp.TypeName = req.ProviderTypeName + "_zone"`.
func typeNameSuffix(function *ast.FuncDecl) string {
	if function.Body == nil {
		return ""
	}
	var suffix string
	ast.Inspect(function.Body, func(n ast.Node) bool {
		if suffix != "" {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		target, ok := assign.Lhs[0].(*ast.SelectorExpr)
		if !ok || target.Sel.Name != "TypeName" {
			return true
		}
		sum, ok := assign.Rhs[0].(*ast.BinaryExpr)
		if !ok {
			return true
		}
		left, ok := sum.X.(*ast.SelectorExpr)
		if !ok || left.Sel.Name != "ProviderTypeName" {
			return true
		}
		if value, ok := basicString(sum.Y); ok && strings.HasPrefix(value, "_") {
			suffix = value
		}
		return true
	})
	return suffix
}

// frameworkSchemaFromCall resolves `resp.Schema = ResourceSchema(ctx)` to the
// schema.Schema literal the named same-package function returns.
func frameworkSchemaFromCall(method *ast.FuncDecl, servicePackage *packageIndex) *ast.CompositeLit {
	var result *ast.CompositeLit
	ast.Inspect(method.Body, func(n ast.Node) bool {
		if result != nil {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, rhs := range assign.Rhs {
			call, ok := rhs.(*ast.CallExpr)
			if !ok {
				continue
			}
			functionName, ok := call.Fun.(*ast.Ident)
			if !ok {
				continue
			}
			function, ok := servicePackage.funcs[functionName.Name]
			if !ok || function.Body == nil {
				continue
			}
			if literal := returnedStructLit(function); literal != nil &&
				isSelectorType(literal.Type, "schema", "Schema") {
				result = literal
				return false
			}
		}
		return true
	})
	return result
}

// returnedStructLit returns the struct literal a function returns directly,
// such as `return schema.Schema{...}` or `return schema.ListNestedBlock{...}`.
func returnedStructLit(function *ast.FuncDecl) *ast.CompositeLit {
	if function.Body == nil {
		return nil
	}
	for _, statement := range function.Body.List {
		returnStatement, ok := statement.(*ast.ReturnStmt)
		if !ok || len(returnStatement.Results) != 1 {
			continue
		}
		if literal := asStructLit(returnStatement.Results[0]); literal != nil {
			return literal
		}
	}
	return nil
}

// frameworkHelperLiteral resolves an attribute or block built by a helper call,
// `"metadata": common.MetadataSchema("namespace", true)`, to the literal the
// helper returns. Same-package helpers and helpers in the packages registered
// in helperPackages are followed; only extractors that register helper packages
// get this, so the AWS pack does not change.
func frameworkHelperLiteral(expression ast.Expr, servicePackage *packageIndex) *ast.CompositeLit {
	if servicePackage.helperPackages == nil {
		return nil
	}
	call, ok := expression.(*ast.CallExpr)
	if !ok {
		return nil
	}
	var function *ast.FuncDecl
	switch callee := call.Fun.(type) {
	case *ast.Ident:
		function = servicePackage.funcs[callee.Name]
	case *ast.SelectorExpr:
		packageName, ok := callee.X.(*ast.Ident)
		if !ok {
			return nil
		}
		helperPackage, ok := servicePackage.helperPackages[packageName.Name]
		if !ok {
			return nil
		}
		function = helperPackage.funcs[callee.Sel.Name]
	}
	if function == nil {
		return nil
	}
	return returnedStructLit(function)
}
