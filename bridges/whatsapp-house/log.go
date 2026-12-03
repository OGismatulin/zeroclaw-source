package main

import (
	waLog "go.mau.fi/whatsmeow/util/log"
	"io"
	"log"
	"os"
)

var bridgeLog = log.New(os.Stderr, "[bridge] ", 0)

type warnLogger struct {
	log    *log.Logger
	module string
}

func libraryLogger(w io.Writer) waLog.Logger {
	return warnLogger{log.New(w, "", log.LstdFlags), "whatsmeow"}
}
func (l warnLogger) Sub(s string) waLog.Logger { return warnLogger{l.log, l.module + "/" + s} }
func (l warnLogger) Warnf(s string, a ...any) {
	l.log.Printf("[%s WARN] "+s, append([]any{l.module}, a...)...)
}
func (l warnLogger) Errorf(s string, a ...any) {
	l.log.Printf("[%s ERROR] "+s, append([]any{l.module}, a...)...)
}
func (l warnLogger) Infof(string, ...any)  {}
func (l warnLogger) Debugf(string, ...any) {}
