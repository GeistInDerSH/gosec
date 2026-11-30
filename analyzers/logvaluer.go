package analyzers

import (
	"go/types"
	"reflect"

	"github.com/securego/gosec/v2/analyzers/preanalysis/wrappinginterface"
	"github.com/securego/gosec/v2/taint"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
)

// LogValuer returns a configuration for detecting misconfigured LogValuer types.
func LogValuer() taint.Config {
	return taint.Config{
		Sources:    []taint.Source{},
		Sanitizers: []taint.Sanitizer{},
		Sinks: []taint.Sink{
			// log/slog structured logging functions have the signature:
			//   func Warn(msg string, args ...any)
			{Package: "log/slog", Method: "Info"},
			{Package: "log/slog", Method: "Warn"},
			{Package: "log/slog", Method: "Error"},
			{Package: "log/slog", Method: "Debug"},
			{Package: "log/slog", Method: "InfoContext"},
			{Package: "log/slog", Method: "WarnContext"},
			{Package: "log/slog", Method: "ErrorContext"},
			{Package: "log/slog", Method: "DebugContext"},
			{Package: "log/slog", Method: "Log"},
			{Package: "log/slog", Method: "LogAttrs"},
			{Package: "log/slog", Receiver: "Logger", Method: "Info", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "Warn", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "Error", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "Debug", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "InfoContext", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "WarnContext", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "ErrorContext", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "DebugContext", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "Log", Pointer: true},
			{Package: "log/slog", Receiver: "Logger", Method: "LogAttrs", Pointer: true},
		},
		AdditionalAnalyzers: []*analysis.Analyzer{SlogLogValuerAnalyzer},
		AdditionalConfigFn: func(pass *analysis.Pass) *taint.Config {
			result, ok := pass.ResultOf[SlogLogValuerAnalyzer]
			if !ok {
				return nil
			}

			leaks, ok := result.(wrappinginterface.Leaks)
			if !ok {
				return nil
			}

			src := make([]taint.Source, len(leaks))
			for i, leak := range leaks {
				src[i] = taint.Source{
					Package: leak.Package,
					Name:    leak.Name,
					Pointer: leak.Pointer,
					IsFunc:  false,
				}
			}
			return &taint.Config{Sources: src}
		},
	}
}

// newLogValuerAnalyzer creates an analyzer for detecting logging of potentially
// sensitive information via taint analysis (G711)
func newLogValuerAnalyzer(id string, description string) *analysis.Analyzer {
	config := LogValuer()
	rule := LogValuerRule
	rule.ID = id
	rule.Description = description
	return taint.NewGosecAnalyzer(&rule, &config)
}

// SlogLogValuerAnalyzer is a pre-analyzer that collects parent types inside the package being
// analyzed that have a field implementing the slog.LogValuer interface, but the parent type does
// not.
// Passing the parent type to one of the logging functions would cause the unredacted value to
// be logged.
var SlogLogValuerAnalyzer = &analysis.Analyzer{
	Name: "LogValuer",
	Doc: "Check if a value implementing slog.LogValuer is passed to " +
		"an slog function in a type not implementing the interface.",
	Run: wrappinginterface.MakeRunner(func(pkg *types.Package) (*types.Interface, error) {
		return wrappinginterface.ResolveInterface(pkg, "log/slog", "LogValuer")
	}),
	Requires:   []*analysis.Analyzer{buildssa.Analyzer},
	ResultType: reflect.TypeFor[wrappinginterface.Leaks](),
}
