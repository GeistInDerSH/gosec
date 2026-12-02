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
	var (
		plainCheckedArgs     []int
		ctxCheckedArgs       []int
		logCheckedArgs       []int
		methodLogCheckedArgs []int
	)
	plainGuards := make(map[int]taint.Guard)
	ctxGuards := make(map[int]taint.Guard)
	logGuards := make(map[int]taint.Guard)
	methodLogGuards := make(map[int]taint.Guard)

	guard := taint.Guard{Value: "log/slog.LogValuer", SkipWhenTypeMatches: true}
	for i := range 100 {
		// Skip checking the required arguments, and instead check the
		// valid positions for values in the key-value pair slog function calls.
		// e.g. In slog.Debug("required", "k1", v1, "k2", v2) v1 and v2 should be
		// inspected.
		offset := (i + 1) * 2

		plainGuards[offset] = guard
		plainCheckedArgs = append(plainCheckedArgs, offset)
		ctxGuards[offset+1] = guard
		ctxCheckedArgs = append(ctxCheckedArgs, offset+1)
		logGuards[offset+2] = guard
		logCheckedArgs = append(logCheckedArgs, offset+2)
		methodLogGuards[offset+3] = guard
		methodLogCheckedArgs = append(methodLogCheckedArgs, offset+3)
	}

	// Methods have the first arg as the receiver, so skip that too
	methodGuards := ctxGuards
	methodCheckedArgs := ctxCheckedArgs
	methodCtxGuards := logGuards
	methodCtxCheckedArgs := logCheckedArgs

	return taint.Config{
		Sources:    []taint.Source{},
		Sanitizers: []taint.Sanitizer{},
		Sinks: []taint.Sink{
			// log/slog structured logging functions have the signature:
			//   func Warn(msg string, args ...any)
			{Package: "log/slog", Method: "Info", ArgTypeGuards: plainGuards, CheckArgs: plainCheckedArgs},
			{Package: "log/slog", Method: "Warn", ArgTypeGuards: plainGuards, CheckArgs: plainCheckedArgs},
			{Package: "log/slog", Method: "Error", ArgTypeGuards: plainGuards, CheckArgs: plainCheckedArgs},
			{Package: "log/slog", Method: "Debug", ArgTypeGuards: plainGuards, CheckArgs: plainCheckedArgs},
			{Package: "log/slog", Method: "InfoContext", ArgTypeGuards: ctxGuards, CheckArgs: ctxCheckedArgs},
			{Package: "log/slog", Method: "WarnContext", ArgTypeGuards: ctxGuards, CheckArgs: ctxCheckedArgs},
			{Package: "log/slog", Method: "ErrorContext", ArgTypeGuards: ctxGuards, CheckArgs: ctxCheckedArgs},
			{Package: "log/slog", Method: "DebugContext", ArgTypeGuards: ctxGuards, CheckArgs: ctxCheckedArgs},
			{Package: "log/slog", Method: "Log", ArgTypeGuards: logGuards, CheckArgs: logCheckedArgs},
			// Don't check the guards, since they should all be log/slog.Attr
			{Package: "log/slog", Method: "LogAttrs", CheckArgs: logCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "Info", Pointer: true, ArgTypeGuards: methodGuards, CheckArgs: methodCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "Warn", Pointer: true, ArgTypeGuards: methodGuards, CheckArgs: methodCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "Error", Pointer: true, ArgTypeGuards: methodGuards, CheckArgs: methodCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "Debug", Pointer: true, ArgTypeGuards: methodGuards, CheckArgs: methodCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "InfoContext", Pointer: true, ArgTypeGuards: methodCtxGuards, CheckArgs: methodCtxCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "WarnContext", Pointer: true, ArgTypeGuards: methodCtxGuards, CheckArgs: methodCtxCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "ErrorContext", Pointer: true, ArgTypeGuards: methodCtxGuards, CheckArgs: methodCtxCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "DebugContext", Pointer: true, ArgTypeGuards: methodCtxGuards, CheckArgs: methodCtxCheckedArgs},
			{Package: "log/slog", Receiver: "Logger", Method: "Log", Pointer: true, ArgTypeGuards: methodLogGuards, CheckArgs: methodLogCheckedArgs},
			// Don't check the guards, since they should all be log/slog.Attr
			{Package: "log/slog", Receiver: "Logger", Method: "LogAttrs", Pointer: true, CheckArgs: methodLogCheckedArgs},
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
