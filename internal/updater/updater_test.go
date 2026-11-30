//go:build windows

package updater

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.3.0", "v1.4.0", -1},
		{"v1.4.0", "1.4.0", 0},
		{"v1.4.1", "v1.4.0", 1},
		{"v2.0.0", "v1.9.9", 1},
		{"v1.3.0-beta.1", "v1.3.1", -1},
		{"1.10.0", "1.2.0", 1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseSHA256Sums(t *testing.T) {
	sums := "631632682831d9d5c9bed2ac9854d0b1f99838d547b74c01f2fdcfaa21e6d76e  MyProxifier-v1.3.0-windows-amd64.zip\n"
	got := ParseSHA256Sums(sums, "MyProxifier-v1.3.0-windows-amd64.zip")
	if got != "631632682831d9d5c9bed2ac9854d0b1f99838d547b74c01f2fdcfaa21e6d76e" {
		t.Fatalf("unexpected sha256: %q", got)
	}
	if miss := ParseSHA256Sums(sums, "other.zip"); miss != "" {
		t.Fatalf("expected empty digest for unknown asset, got %q", miss)
	}
}

func TestExtractUpdateZipPreservesProfile(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "release.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	entries := map[string]string{
		"MyProxifier.exe": "fake-exe-bytes",
		"geoip.dat":       "fake-geoip",
		"profile.yaml":    "should-be-skipped",
	}
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	stageDir := filepath.Join(tmp, "stage")
	files, err := ExtractUpdateZip(zipPath, stageDir)
	if err != nil {
		t.Fatalf("ExtractUpdateZip failed: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 extracted files (skipping profile.yaml), got %v", files)
	}
	if _, err := os.Stat(filepath.Join(stageDir, "profile.yaml")); !os.IsNotExist(err) {
		t.Fatal("profile.yaml should never be extracted into staging dir")
	}
	b, err := os.ReadFile(filepath.Join(stageDir, "MyProxifier.exe"))
	if err != nil || string(b) != "fake-exe-bytes" {
		t.Fatalf("unexpected extracted exe content: %q, err=%v", string(b), err)
	}
}

func TestBuildUpdateScript(t *testing.T) {
	script := BuildUpdateScript(12345, `D:\app\_update_staging`, `D:\app`, `MyProxifier.exe`, []string{"--minimized"})
	for _, want := range []string{
		"$oldPid = 12345",
		"$stagingDir = 'D:\\app\\_update_staging'",
		"$targetDir = 'D:\\app'",
		"$relaunchArgs = @('--minimized')",
		"profile.yaml",
		"Start-Process -FilePath $exePath",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected script to contain %q", want)
		}
	}
}
