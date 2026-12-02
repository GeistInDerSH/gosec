// Package wrappinginterface provides the utilities to build an analysis.Analyzer
// that can provide taint.Analyzer with additional Sources, Sinks, and Sanitizers.
//
// The generated analyzer attempts to detect cases where a given interface implemented
// on struct member, or the base of a new type is not implemented on the parent type.
//
// The motivating example is the following:
//
// ```go
// package main
//
// type Password string
// type Username string
//
//	func (Password) LogValue() slog.Value {
//	  return slog.StringValue("REDACTED")
//	}
//
//	type Login struct {
//	   User Username
//	   Pass Password
//	}
//
//	func Leak(login *Login) {
//	  slog.Info("This leaks", "login", login) // INFO This leaks login="&{User:JDoe Pass:super_secret}"
//	  slog.Info("This does not leak", "password", login.Pass) // INFO This does not leak password=REDACTED
//	}
//
// ```
package wrappinginterface

import (
	"errors"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Set an arbitrary power of two cutoff depth to avoid infinitely
// descending the type hierarchy.
const maxTypeDepth = 64

type LeakySource struct {
	Package string
	Name    string
	Pointer bool
}

type Leaks []LeakySource

// InterfaceLookupFn is  a function to resolve a specific interface we want
// to check for.
//
// If the target interface could not be found, ErrInterfaceNotFound
// should be returned so the analysis can stop early.
type InterfaceLookupFn func(*types.Package) (*types.Interface, error)

var ErrInterfaceNotFound = errors.New("target interface not found")

func ResolveInterface(pkg *types.Package, targetPath, targetName string) (*types.Interface, error) {
	if pkg == nil {
		return nil, ErrInterfaceNotFound
	}

	for _, importPkg := range pkg.Imports() {
		if importPkg == nil || importPkg.Path() != targetPath {
			continue
		}

		obj := importPkg.Scope().Lookup(targetName)
		if obj == nil {
			continue
		}

		ifaceT := obj.Type()
		var iface *types.Interface
		if named, ok := ifaceT.(*types.Named); ok {
			iface, ok = named.Underlying().(*types.Interface)
			if !ok {
				continue
			}
			return iface, nil
		} else if iface, ok = ifaceT.(*types.Interface); ok {
			return iface, nil
		}
	}

	return nil, ErrInterfaceNotFound
}

func MakeRunner(fn InterfaceLookupFn) func(*analysis.Pass) (any, error) {
	return func(pass *analysis.Pass) (any, error) {
		var leakySources Leaks
		targetIface, err := fn(pass.Pkg)
		if err != nil {
			// target not used, no analysis to be done
			if errors.Is(err, ErrInterfaceNotFound) {
				return leakySources, nil
			}
			return leakySources, nil
		}

		checker := newAnalyzer(targetIface)

		pkgPath := pass.Pkg.Path()
		uniqueLeaks := make(map[LeakySource]struct{})
		for _, typeValue := range pass.TypesInfo.Types {
			ty := typeValue.Type
			if types.Implements(ty, targetIface) && types.Implements(types.NewPointer(ty), targetIface) {
				checker.types[ty] = true
				continue
			}

			seen := make(map[types.Type]bool)
			safe, leaks := checker.isSafe(ty, 0, seen)
			if safe {
				checker.types[ty] = true
				continue
			}

			for _, leak := range leaks {
				name := string(leak)
				isPointer := strings.HasPrefix(name, "*")
				name = strings.TrimPrefix(name, "*")
				name = strings.TrimPrefix(name, pkgPath)
				name = strings.TrimPrefix(name, ".")

				src := LeakySource{
					Package: pkgPath,
					Name:    name,
					Pointer: isPointer,
				}
				uniqueLeaks[src] = struct{}{}
			}
		}

		return Leaks(slices.Collect(maps.Keys(uniqueLeaks))), nil
	}
}

type LeakyType string

type analyzer struct {
	target *types.Interface
	types  map[types.Type]bool
}

func newAnalyzer(target *types.Interface) *analyzer {
	return &analyzer{
		target: target,
		types:  make(map[types.Type]bool),
	}
}

func (a *analyzer) isSafe(ty types.Type, depth uint, seen map[types.Type]bool) (bool, []LeakyType) {
	if depth > maxTypeDepth {
		return true, nil
	}

	// We've already analyzed this type
	if seen[ty] {
		return true, nil
	}
	seen[ty] = true

	// Check if the type is safe
	implementsTarget := types.Implements(ty, a.target)
	a.types[ty] = implementsTarget
	if implementsTarget {
		return true, nil
	}

	switch t := ty.(type) {
	case *types.Alias:
		return a.isSafe(t.Underlying(), depth+1, seen)
	case *types.Array:
		return a.isSafe(t.Elem(), depth+1, seen)
	case *types.Basic:
		return true, nil
	case *types.Chan:
		return a.isSafe(t.Elem(), depth+1, seen)
	case *types.Interface:
		return a.isSafe(t.Underlying(), depth+1, seen)
	case *types.Map:
		safeKey, leaks := a.isSafe(t.Key(), depth+1, seen)
		safeVal, valLeaks := a.isSafe(t.Elem(), depth+1, seen)

		leaks = append(leaks, valLeaks...)
		if !safeKey {
			leaks = append(leaks, LeakyType(t.String()))
		}
		if !safeVal {
			leaks = append(leaks, LeakyType(t.String()))
		}
		safe := safeKey && safeVal
		return safe, leaks
	case *types.Named:
		isSafe, leaks := a.isSafe(t.Underlying(), depth+1, seen)
		if !isSafe {
			leaks = append(leaks, LeakyType(t.String()))
		}
		return isSafe, leaks
	case *types.Pointer:
		safe, leaks := a.isSafe(t.Elem(), depth+1, seen)
		if !safe {
			leaks[len(leaks)-1] = LeakyType(t.String())
			return false, leaks
		}
	case *types.Slice:
		return a.isSafe(t.Elem(), depth+1, seen)
	case *types.Struct:
		var allLeaks []LeakyType
		for field := range t.Fields() {
			fieldType := field.Type()
			safe, leaks := a.isSafe(fieldType, depth+1, seen)
			if !safe {
				allLeaks = append(allLeaks, leaks...)
			}

			if a.types[fieldType] && !implementsTarget {
				allLeaks = append(allLeaks, LeakyType(t.String()))
			}
		}
		if len(allLeaks) != 0 {
			return false, allLeaks
		}
	case *types.Tuple: // Completeness, but not reachable
		return true, nil
	case *types.TypeParam: // Completeness, but not reachable
		return true, nil
	case *types.Union: // Completeness, but not reachable
		return true, nil
	}
	return true, nil
}
