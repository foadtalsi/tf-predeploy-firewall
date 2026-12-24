package main

import (
	"go/ast"
	"strings"
)

// An argument absent from the ForceNew lists is either one that is updated in
// place or one whose schema this extractor could not read. A pack for detecting
// replacements does not care, but comparing two versions does: only an argument
// that was read and is updated in place can be said to "now recreate" the
// resource. InPlace holds those.
//
// Reading a schema literal is not always enough to tell. The names collected
// here are left out of InPlace:
//
//   - those the code changes after the literal, usually behind a feature flag:
//     `resource.Schema["sku"].ForceNew = false` or `resource.Schema["sku"] = &...`;
//   - those replaced under a condition:
//     `customdiff.ForceNewIfChange("size", ...)` or `d.ForceNew("size")`.

// uncertainNames returns the argument names the given functions set or
// conditionally replace, following the same-package functions they call and the
// ones their Schema, SchemaFunc and CustomizeDiff fields name.
func uncertainNames(servicePackage *packageIndex, functions ...*ast.FuncDecl) map[string]bool {
	names := map[string]bool{}
	visited := map[*ast.FuncDecl]bool{}

	var visit func(function *ast.FuncDecl)
	follow := func(expression ast.Expr) {
		if identifier, ok := expression.(*ast.Ident); ok {
			visit(servicePackage.funcs[identifier.Name])
		}
	}
	visit = func(function *ast.FuncDecl) {
		if function == nil || function.Body == nil || visited[function] {
			return
		}
		visited[function] = true
		ast.Inspect(function.Body, func(node ast.Node) bool {
			switch v := node.(type) {
			case *ast.AssignStmt:
				for _, target := range v.Lhs {
					addIndexedNames(target, servicePackage, names)
				}
				if len(v.Lhs) > 0 && strings.Contains(expressionName(v.Lhs[0]), "RequiresReplace") {
					addTextNames(v, servicePackage, names)
				}
			case *ast.CallExpr:
				follow(v.Fun)
				if strings.Contains(expressionName(v.Fun), "ForceNew") {
					addTextNames(v, servicePackage, names)
				}
			case *ast.KeyValueExpr:
				switch expressionName(v.Key) {
				case "Schema", "SchemaFunc":
					follow(v.Value)
				case "CustomizeDiff":
					ast.Inspect(v.Value, func(inner ast.Node) bool {
						if identifier, ok := inner.(*ast.Ident); ok {
							follow(identifier)
						}
						return true
					})
				}
			}
			return true
		})
	}
	for _, function := range functions {
		visit(function)
	}
	return names
}

// expressionName returns the last name of `ForceNew`, `d.ForceNew` or
// `customdiff.ForceNewIf`.
func expressionName(expression ast.Expr) string {
	switch v := expression.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return v.Sel.Name
	}
	return ""
}

// addIndexedNames records the keys of an assignment's target:
// `resource.Schema["sku"].ForceNew`.
func addIndexedNames(target ast.Expr, servicePackage *packageIndex, names map[string]bool) {
	ast.Inspect(target, func(node ast.Node) bool {
		if index, ok := node.(*ast.IndexExpr); ok {
			if name, ok := resolveString(index.Index, servicePackage, servicePackage.providerConstants); ok {
				names[name] = true
			}
		}
		return true
	})
}

// addTextNames records every argument named in a node. In a path such as
// "disk.0.size", the argument is the last part.
func addTextNames(node ast.Node, servicePackage *packageIndex, names map[string]bool) {
	ast.Inspect(node, func(inner ast.Node) bool {
		expression, ok := inner.(ast.Expr)
		if !ok {
			return true
		}
		if text, ok := resolveString(expression, servicePackage, servicePackage.providerConstants); ok {
			names[text[strings.LastIndex(text, ".")+1:]] = true
		}
		return true
	})
}

// recordInPlace keeps the arguments a walk found to be updated in place, except
// the uncertain ones.
func (index *forceNewIndex) recordInPlace(resourceType string, uncertain map[string]bool) {
	for path, attributes := range index.walked {
		if index.insideReplacement(resourceType, path) {
			continue
		}
		for _, attribute := range attributes {
			if uncertain[attribute] || index.holdsReplacement(resourceType, path, attribute) {
				continue
			}
			if index.InPlace[resourceType] == nil {
				index.InPlace[resourceType] = map[string][]string{}
			}
			index.InPlace[resourceType][path] = append(index.InPlace[resourceType][path], attribute)
		}
	}
	index.walked = map[string][]string{}
}

// canBeWritten reports whether an attribute is Optional or Required. One the
// provider computes could not be changed at all in that version.
func canBeWritten(body *ast.CompositeLit) bool {
	for _, element := range body.Elts {
		entry, ok := element.(*ast.KeyValueExpr)
		if ok && (expressionName(entry.Key) == "Optional" || expressionName(entry.Key) == "Required") {
			return true
		}
	}
	return false
}

// holdsReplacement reports whether an argument inside a block is ForceNew.
// Changing the block then already recreates the resource.
func (index *forceNewIndex) holdsReplacement(resourceType, path, block string) bool {
	if path != "" {
		block = path + "." + block
	}
	for nested := range index.Nested[resourceType] {
		if nested == block || strings.HasPrefix(nested, block+".") {
			return true
		}
	}
	return false
}

// insideReplacement reports whether a block, or one around it, is ForceNew
// itself. Changing an argument inside may then recreate the resource although
// the argument carries no flag.
func (index *forceNewIndex) insideReplacement(resourceType, path string) bool {
	for path != "" {
		parent, name := "", path
		attributes := index.TopLevel[resourceType]
		if dot := strings.LastIndex(path, "."); dot >= 0 {
			parent, name = path[:dot], path[dot+1:]
			attributes = index.Nested[resourceType][parent]
		}
		for _, attribute := range attributes {
			if attribute == name {
				return true
			}
		}
		path = parent
	}
	return false
}
