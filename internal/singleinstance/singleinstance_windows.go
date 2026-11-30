//go:build windows

package singleinstance

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Lock holds the OS named mutex handle for single-instance enforcement.
type Lock struct {
	handle windows.Handle
}

// Acquire tries to acquire a per-user Windows named mutex.
// Returns (lock, true) if this is the sole instance, or (nil, false) if another instance is running.
func Acquire(mutexName string) (*Lock, bool) {
	if strings.TrimSpace(mutexName) == "" {
		mutexName = `Local\MyProxifier_SingleInstance_v1`
	}
	namePtr, err := windows.UTF16PtrFromString(mutexName)
	if err != nil {
		return nil, true
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if h == 0 {
		return nil, true
	}
	if err == windows.ERROR_ALREADY_EXISTS {
		_ = windows.CloseHandle(h)
		return nil, false
	}
	return &Lock{handle: h}, true
}

// Release frees the named mutex handle.
func (l *Lock) Release() {
	if l != nil && l.handle != 0 {
		_ = windows.CloseHandle(l.handle)
		l.handle = 0
	}
}

// WakeExisting asks an already-running MyProxifier instance to show its main window via loopback API.
func WakeExisting(uiListenAddr string) {
	addr := strings.TrimSpace(uiListenAddr)
	if addr == "" {
		addr = "127.0.0.1:17890"
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Post(fmt.Sprintf("http://%s/api/window/show", addr), "application/json", nil)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}
