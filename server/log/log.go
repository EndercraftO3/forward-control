package log

import (
	"fmt"
	"strings"
	"time"
)

func log(caller, logentry, level string) {
	t := time.Now()
	timestamp := fmt.Sprintf("%02d/%02d %02d:%02d:%02d.%05d", t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond()/10000)
	if !strings.HasSuffix(logentry, "\n") {
		logentry += "\n"
	}
	fmt.Printf("%s [%s/%s] %s", timestamp, caller, level, logentry)
}

func Info(caller string, logentry string, args ...any) {
	log(caller, fmt.Sprintf(logentry, args...), "INFO")
}

func Warn(caller string, logentry string, args ...any) {
	log(caller, fmt.Sprintf(logentry, args...), "WARN")
}

func Error(caller string, logentry string, args ...any) {
	log(caller, fmt.Sprintf(logentry, args...), "ERROR")
}
