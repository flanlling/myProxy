//go:build windows

package autostart

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
)

func TestBuildTaskXMLValidAndSafe(t *testing.T) {
	xmlText := BuildTaskXML(
		`D:\Apps\My & Proxifier\MyProxifier.exe`,
		`--minimized`,
		`D:\Apps\My & Proxifier`,
		`DESKTOP-TEST\alice`,
	)

	// Verify well-formed XML (replace UTF-16 declaration with UTF-8 for Go's xml.Unmarshal check)
	utf8XML := strings.Replace(xmlText, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
	var parsed interface{}
	if err := xml.Unmarshal([]byte(utf8XML), &parsed); err != nil {
		t.Fatalf("BuildTaskXML produced invalid XML: %v\n%s", err, xmlText)
	}

	mustContain := []string{
		`<LogonTrigger>`,
		`<RunLevel>HighestAvailable</RunLevel>`,
		`<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`,
		`<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`,
		`<Command>D:\Apps\My &amp; Proxifier\MyProxifier.exe</Command>`,
		`<Arguments>--minimized</Arguments>`,
		`<WorkingDirectory>D:\Apps\My &amp; Proxifier</WorkingDirectory>`,
		`<UserId>DESKTOP-TEST\alice</UserId>`,
	}
	for _, want := range mustContain {
		if !strings.Contains(xmlText, want) {
			t.Fatalf("expected XML to contain %q, got:\n%s", want, xmlText)
		}
	}
}

func TestEncodeUTF16LEWithBOM(t *testing.T) {
	raw := EncodeUTF16LEWithBOM("AB")
	want := []byte{0xFF, 0xFE, 'A', 0x00, 'B', 0x00}
	if !bytes.Equal(raw, want) {
		t.Fatalf("EncodeUTF16LEWithBOM(\"AB\") = %x, want %x", raw, want)
	}
}
