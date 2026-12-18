//go:build !windows

package sessionidle

import (
	"errors"
	"time"
)

var ErrUnsupported = errors.New("native session idle detection is supported only on Windows")

func Supported() bool { return false }

func IdleDuration() (time.Duration, error) {
	return 0, ErrUnsupported
}

func ClipboardSequence() uint32 { return 0 }
