package logger

import (
	"fmt"
	"log/slog"
)

type ProxyLogger struct {
	Logger *slog.Logger
}

func (l ProxyLogger) Printf(format string, v ...any) {
	msg := fmt.Sprintf(format, v...)
	l.Logger.Info(msg)
}
