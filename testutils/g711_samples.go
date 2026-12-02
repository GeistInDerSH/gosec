package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG711 - Logging of potentially sensitive information
var SampleCodeG711 = []CodeSample{
	// No sensitive information goes to the logs
	{[]string{`
package main

import "log/slog"

func Log() {
	slog.Info("Processing")
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"log/slog"
	"time"
)

func logTime() {
	slog.Info("This function doesn't have any protected data",
		"unix_time", time.Now().Unix())
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "log/slog"

func main() {
	slog.Info("Basic Types",
		"int", int(0),
		"int8", int8(0),
		"int16", int16(0),
		"int32", int32(0),
		"int64", int64(0),
		"uint", uint(0),
		"uint8", uint8(0),
		"uint16", uint16(0),
		"uint32", uint32(0),
		"uint64", uint64(0),
		"rune", rune('a'),
		"bool", true,
		"float32", float32(0.0),
		"float64", float64(0.0),
		"complex64", complex64(0.0i),
		"complex128", complex128(0.0i),
		"byte", byte('a'),
		"uintptr", uintptr(0),
		"chan", make(chan int),
		"chan<-", make(chan<- int),
		"<-chan", make(<-chan int),
		"func()", func() {},
	)
}
`}, 0, gosec.NewConfig()},
	// This is a leak, but it is intentionally casting from a
	// protected type to an unprotected type.
	{[]string{`
package main

import "log/slog"

type Password string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

func IntentionalLeak(pass Password) {
	slog.Info("Explicit leak", "password", string(pass))
}
`}, 0, gosec.NewConfig()},
	// The sink is not reachable via SSA
	{[]string{`
package main

import "log/slog"

type Password string
type Username string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type Login struct {
	User Username
	Pass Password
}

func LogWithNonSink() {
	fn := slog.Debug
	fn = func(s string, a ...any) {}
	login := &Login{
		User: Username("JDoe"),
		Pass: Password("SECRET"),
	}
	fn("Leak", "login", login)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import "log/slog"

type Password string
type Username string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type ProtectedLogin struct {
	User Username
	Pass Password
}

func (l *ProtectedLogin) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("username", l.User),
		slog.Any("password", l.Pass),
	)
}

func Log(login *ProtectedLogin) {
	slog.Info("log with attr", slog.Any("login", login))
}
`}, 0, gosec.NewConfig()},
	// Slog isn't used
	{[]string{`
package main

import "fmt"

type Password string
type Username string

type Login struct {
	User Username
	Pass Password
}

func Leak() {
	login := &Login{
		User: Username("JDoe"),
		Pass: Password("SECRET"),
	}
	fmt.Printf("%+v", login)
}
`}, 0, gosec.NewConfig()},
	// Password implements LogValue so it should be safe to log
	{[]string{`
package main

import "log/slog"

type Username string
type Password string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type Login struct {
	User Username
	Pass Password
}

func Log(l *Login) {
	slog.Info("Processing", "login", l.Pass)
}
`}, 0, gosec.NewConfig()},
	// Login doesn't implement LogValue, but Password does.
	// Logging Login will cause Password to be printed in clear text.
	{[]string{`
package main

import "log/slog"

type Username string
type Password string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type Login struct {
	User Username
	Pass Password
}

func Log(l *Login) {
	slog.Info("Processing", "login", l)
}
`}, 1, gosec.NewConfig()},
	// Struct aliasing
	{[]string{`
package main

import "log/slog"

type Username string
type Password string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type Login struct {
	User Username
	Pass Password
}

type AliasedLogin = Login

func Log(l *AliasedLogin) {
	slog.Info("Processing", "login", l)
}
`}, 1, gosec.NewConfig()},

	{[]string{`
package main

import "log/slog"

type Password string
type Username string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type Login struct {
	User Username
	Pass Password
}

func AliasedCall(cond bool, login *Login) {
	var logFn func(string, ...any)
	if cond {
		logFn = func(s string, a ...any) {}
	} else {
		logFn = slog.Info
	}

	logFn("Leak", "login", login) 
}
`}, 1, gosec.NewConfig()},
	// Using methods on the *slog.Logger
	{[]string{`
package main

import "log/slog"

type Password string
type Username string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type Login struct {
	User Username
	Pass Password
}

func WithLogger(login *Login) {
	logger := slog.Default()
	logger.Info("This leaks", "login", login) 
}
`}, 1, gosec.NewConfig()},
	// Simple recursive struct
	{[]string{`
package main

import "log/slog"

type Password string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type Cons struct {
	car Password
	cdr *Cons
}

func SimpleLinkedList(cons *Cons) {
	slog.Info("recursive struct leaking", "cons", cons)
}
`}, 1, gosec.NewConfig()},
	// More complex recursive struct
	{[]string{`
package main

import "log/slog"

type Password string

func (Password) LogValue() slog.Value {
	return slog.StringValue("REDACTED")
}

type A struct {
	b *B
}

type B struct {
	c *C
}

type C struct {
	a    *A
	pass Password
}

func RecursiveStructs(a *A) {
	slog.Info("multiple recursion", "recursive", a)
}
`}, 1, gosec.NewConfig()},
}
