//go:build windows

package app

import (
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// RunningProcess summarizes an active Windows process for the rule application picker.
type RunningProcess struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// ListRunningProcesses snapshots active Windows processes (deduplicated & sorted)
// so users can pick running apps like chrome.exe or idea64.exe when creating rules.
func (s *Service) ListRunningProcesses() []RunningProcess {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return []RunningProcess{}
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return []RunningProcess{}
	}

	counts := make(map[string]int)
	display := make(map[string]string)
	for {
		name := strings.TrimSpace(windows.UTF16ToString(entry.ExeFile[:]))
		if name != "" && !strings.EqualFold(name, "[System Process]") && !strings.EqualFold(name, "System") {
			key := strings.ToLower(name)
			counts[key]++
			if _, ok := display[key]; !ok {
				display[key] = name
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	out := make([]RunningProcess, 0, len(counts))
	for k, cnt := range counts {
		out = append(out, RunningProcess{
			Name:  display[k],
			Count: cnt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}
