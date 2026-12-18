//go:build windows

package sessionidle

import (
	"errors"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type lastInputInfo struct {
	CbSize uint32
	DwTime uint32
}

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetLastInputInfo       = user32.NewProc("GetLastInputInfo")
	procGetClipboardSequenceNo = user32.NewProc("GetClipboardSequenceNumber")
	procGetTickCount           = kernel32.NewProc("GetTickCount")
)

// Supported reports that native Windows session-idle detection is available.
func Supported() bool { return true }

// IdleDuration returns the time since the last input in the current Windows
// session. GetLastInputInfo is session-specific, not machine-wide.
func IdleDuration() (time.Duration, error) {
	if err := user32.Load(); err != nil {
		return 0, err
	}
	if err := kernel32.Load(); err != nil {
		return 0, err
	}
	if err := procGetLastInputInfo.Find(); err != nil {
		return 0, err
	}
	if err := procGetTickCount.Find(); err != nil {
		return 0, err
	}

	info := lastInputInfo{CbSize: uint32(unsafe.Sizeof(lastInputInfo{}))}
	result, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(&info)
	if result == 0 {
		return 0, errors.New("GetLastInputInfo no pudo obtener la última entrada")
	}

	tick, _, _ := procGetTickCount.Call()
	// Unsigned subtraction handles the DWORD GetTickCount wraparound for
	// intervals shorter than its approximately 49.7-day wrap period.
	elapsedMilliseconds := uint32(tick) - info.DwTime
	// A just-unlocked app necessarily received recent user input. Treat an
	// implausibly large delta as an unreliable API sample rather than locking
	// immediately; GetLastInputInfo documents that dwTime is not strictly
	// monotonic for some injected-input scenarios.
	const maxPlausibleIdle = uint32(24 * 60 * 60 * 1000)
	if elapsedMilliseconds > maxPlausibleIdle {
		return 0, errors.New("GetLastInputInfo devolvió un intervalo no fiable")
	}
	return time.Duration(elapsedMilliseconds) * time.Millisecond, nil
}

// ClipboardSequence returns the Windows clipboard sequence number. It lets
// cleanup skip a clipboard that has changed since GEN2FA copied the OTP.
func ClipboardSequence() uint32 {
	if err := user32.Load(); err != nil {
		return 0
	}
	if err := procGetClipboardSequenceNo.Find(); err != nil {
		return 0
	}
	sequence, _, _ := procGetClipboardSequenceNo.Call()
	return uint32(sequence)
}
