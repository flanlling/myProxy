//go:build windows

package updater

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"myproxifier/internal/proxy"
)

const (
	DefaultRepoOwner  = "flanlling"
	DefaultRepoName   = "myProxy"
	DefaultGeoIPURL   = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
	DefaultGeoSiteURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
)

// UpdateInfo describes the latest release available on GitHub Releases.
type UpdateInfo struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	ReleaseName    string `json:"releaseName"`
	ReleaseNotes   string `json:"releaseNotes"`
	PublishedAt    string `json:"publishedAt"`
	DownloadURL    string `json:"downloadUrl"`
	AssetName      string `json:"assetName"`
	AssetSize      int64  `json:"assetSize"`
	SHA256URL      string `json:"sha256Url,omitempty"`
	HTMLURL        string `json:"htmlUrl"`
}

// UpdateProgress reports live stages of an in-flight application update.
type UpdateProgress struct {
	Stage      string `json:"stage"` // checking | downloading | verifying | extracting | applying | done | error
	Percent    int    `json:"percent"`
	Downloaded int64  `json:"downloaded"`
	Total      int64  `json:"total"`
	Message    string `json:"message"`
}

// GeoUpdateResult summarizes an online hot-update of geoip.dat and geosite.dat.
type GeoUpdateResult struct {
	GeoIPPath   string `json:"geoIpPath"`
	GeoIPSize   int64  `json:"geoIpSize"`
	GeoSitePath string `json:"geoSitePath"`
	GeoSiteSize int64  `json:"geoSiteSize"`
	Reloaded    bool   `json:"reloaded"`
	Message     string `json:"message"`
}

type githubRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	Body        string `json:"body"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// CheckUpdate queries GitHub Releases for the latest MyProxifier release.
// dialers are tried in order (e.g. V2Ray proxy first if active, then direct).
func CheckUpdate(ctx context.Context, currentVersion string, dialers ...proxy.Dialer) (UpdateInfo, error) {
	return CheckUpdateFromURL(
		ctx,
		currentVersion,
		fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", DefaultRepoOwner, DefaultRepoName),
		dialers...,
	)
}

// CheckUpdateFromURL queries a custom GitHub-compatible release API endpoint (useful for tests/mirrors).
func CheckUpdateFromURL(ctx context.Context, currentVersion, apiURL string, dialers ...proxy.Dialer) (UpdateInfo, error) {
	body, err := httpGetBytes(ctx, apiURL, 20*time.Second, dialers...)
	if err != nil {
		return UpdateInfo{}, fmt.Errorf("检查更新失败: %w", err)
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return UpdateInfo{}, fmt.Errorf("解析 Release 元数据失败: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return UpdateInfo{}, fmt.Errorf("未获取到有效版本号")
	}

	info := UpdateInfo{
		CurrentVersion: normalizeVerDisplay(currentVersion),
		LatestVersion:  normalizeVerDisplay(rel.TagName),
		HasUpdate:      CompareVersions(currentVersion, rel.TagName) < 0,
		ReleaseName:    rel.Name,
		ReleaseNotes:   rel.Body,
		PublishedAt:    rel.PublishedAt,
		HTMLURL:        rel.HTMLURL,
	}
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if strings.HasSuffix(lower, ".zip") && strings.Contains(lower, "windows") && strings.Contains(lower, "amd64") {
			info.DownloadURL = a.BrowserDownloadURL
			info.AssetName = a.Name
			info.AssetSize = a.Size
		} else if lower == "sha256sums.txt" {
			info.SHA256URL = a.BrowserDownloadURL
		}
	}
	return info, nil
}

// ApplyUpdate downloads the release ZIP, verifies SHA-256 if available, extracts to a staging directory
// (preserving profile.yaml), invokes onBeforeRestart to unlock files, spawns a detached updater script
// that atomically swaps the binaries and relaunches MyProxifier.exe, and finally calls onQuit.
func ApplyUpdate(
	ctx context.Context,
	info UpdateInfo,
	exePath string,
	relaunchArgs []string,
	onProgress func(UpdateProgress),
	onBeforeRestart func(),
	onQuit func(),
	dialers ...proxy.Dialer,
) error {
	emit := func(stage string, pct int, downloaded, total int64, msg string) {
		if onProgress != nil {
			onProgress(UpdateProgress{
				Stage:      stage,
				Percent:    pct,
				Downloaded: downloaded,
				Total:      total,
				Message:    msg,
			})
		}
	}

	if strings.TrimSpace(info.DownloadURL) == "" {
		return fmt.Errorf("当前 Release 未包含 Windows x64 安装包下载链接")
	}
	if strings.TrimSpace(exePath) == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return fmt.Errorf("获取程序路径失败: %w", err)
		}
	}
	exePath = filepath.Clean(exePath)
	targetDir := filepath.Dir(exePath)
	exeName := filepath.Base(exePath)

	// 1. Download release ZIP to temp file
	tmpDir, err := os.MkdirTemp("", "myproxifier-update-*")
	if err != nil {
		return fmt.Errorf("创建临时更新目录失败: %w", err)
	}
	zipName := info.AssetName
	if zipName == "" {
		zipName = "update.zip"
	}
	zipPath := filepath.Join(tmpDir, zipName)

	emit("downloading", 2, 0, info.AssetSize, fmt.Sprintf("正在下载 %s ...", zipName))
	actualSHA, err := downloadFileWithProgress(ctx, info.DownloadURL, zipPath, info.AssetSize, func(done, total int64) {
		pct := 5
		if total > 0 {
			pct = 5 + int((done*75)/total)
			if pct > 80 {
				pct = 80
			}
		}
		emit("downloading", pct, done, total, fmt.Sprintf("正在下载 %s (%d%%)", zipName, pct))
	}, dialers...)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		emit("error", 0, 0, 0, "下载失败: "+err.Error())
		return fmt.Errorf("下载更新包失败: %w", err)
	}

	// 2. Verify SHA-256 checksum if SHA256SUMS.txt is published
	if strings.TrimSpace(info.SHA256URL) != "" {
		emit("verifying", 84, info.AssetSize, info.AssetSize, "正在校验安装包 SHA-256 签名...")
		sumBytes, serr := httpGetBytes(ctx, info.SHA256URL, 15*time.Second, dialers...)
		if serr == nil {
			expected := ParseSHA256Sums(string(sumBytes), zipName)
			if expected != "" && !strings.EqualFold(expected, actualSHA) {
				_ = os.RemoveAll(tmpDir)
				err := fmt.Errorf("安装包 SHA-256 校验失败: 期望 %s, 实际 %s", expected, actualSHA)
				emit("error", 0, 0, 0, err.Error())
				return err
			}
		}
	}

	// 3. Extract ZIP into staging directory inside targetDir (skipping profile.yaml)
	emit("extracting", 90, info.AssetSize, info.AssetSize, "正在解压更新文件（自动保留 profile.yaml）...")
	stagingDir := filepath.Join(targetDir, "_update_staging")
	_ = os.RemoveAll(stagingDir)
	files, err := ExtractUpdateZip(zipPath, stagingDir)
	_ = os.RemoveAll(tmpDir)
	if err != nil {
		_ = os.RemoveAll(stagingDir)
		emit("error", 0, 0, 0, "解压更新包失败: "+err.Error())
		return fmt.Errorf("解压更新包失败: %w", err)
	}
	if len(files) == 0 {
		_ = os.RemoveAll(stagingDir)
		return fmt.Errorf("更新包内未找到可替换的程序文件")
	}

	// 4. Write detached PowerShell updater script
	emit("applying", 96, info.AssetSize, info.AssetSize, "准备无缝替换并重启 MyProxifier...")
	scriptContent := BuildUpdateScript(os.Getpid(), stagingDir, targetDir, exeName, relaunchArgs)
	scriptPath := filepath.Join(os.TempDir(), fmt.Sprintf("myproxifier-apply-update-%d.ps1", time.Now().UnixNano()))
	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0o600); err != nil {
		_ = os.RemoveAll(stagingDir)
		return fmt.Errorf("写入热更新替换脚本失败: %w", err)
	}

	// 5. Stop interception, xray.exe, and SSH tunnels cleanly so handles are released
	if onBeforeRestart != nil {
		onBeforeRestart()
	}

	// 6. Launch detached hidden PowerShell updater process
	cmd := exec.Command(
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-WindowStyle", "Hidden",
		"-ExecutionPolicy", "Bypass",
		"-File", scriptPath,
	)
	const (
		detachedProcess        = 0x00000008
		createNewProcessGroup  = 0x00000200
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: detachedProcess | createNewProcessGroup,
	}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(scriptPath)
		return fmt.Errorf("启动更新替换进程失败: %w", err)
	}
	_ = cmd.Process.Release()

	emit("done", 100, info.AssetSize, info.AssetSize, fmt.Sprintf("更新已就绪，正在重启至 %s...", info.LatestVersion))

	// 7. Quit current instance cleanly so the updater replaces exe and relaunches
	if onQuit != nil {
		go func() {
			time.Sleep(300 * time.Millisecond)
			onQuit()
		}()
	}
	return nil
}

// UpdateGeoData downloads fresh geoip.dat and geosite.dat files into targetDir without restarting the app.
// swapFn wraps the actual file replacement so the caller can briefly pause & reload xray.exe around the swap.
func UpdateGeoData(
	ctx context.Context,
	targetDir string,
	geoIPURL string,
	geoSiteURL string,
	swapFn func(doSwap func() error) (bool, error),
	dialers ...proxy.Dialer,
) (GeoUpdateResult, error) {
	if strings.TrimSpace(geoIPURL) == "" {
		geoIPURL = DefaultGeoIPURL
	}
	if strings.TrimSpace(geoSiteURL) == "" {
		geoSiteURL = DefaultGeoSiteURL
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return GeoUpdateResult{}, fmt.Errorf("创建目标目录失败: %w", err)
	}

	geoIPPath := filepath.Join(targetDir, "geoip.dat")
	geoSitePath := filepath.Join(targetDir, "geosite.dat")
	geoIPTmp := geoIPPath + ".download.tmp"
	geoSiteTmp := geoSitePath + ".download.tmp"
	defer os.Remove(geoIPTmp)
	defer os.Remove(geoSiteTmp)

	if _, err := downloadFileWithProgress(ctx, geoIPURL, geoIPTmp, 0, nil, dialers...); err != nil {
		return GeoUpdateResult{}, fmt.Errorf("下载 geoip.dat 失败: %w", err)
	}
	ipStat, err := os.Stat(geoIPTmp)
	if err != nil || ipStat.Size() < 64*1024 {
		return GeoUpdateResult{}, fmt.Errorf("下载的 geoip.dat 文件异常（体积过小）")
	}

	if _, err := downloadFileWithProgress(ctx, geoSiteURL, geoSiteTmp, 0, nil, dialers...); err != nil {
		return GeoUpdateResult{}, fmt.Errorf("下载 geosite.dat 失败: %w", err)
	}
	siteStat, err := os.Stat(geoSiteTmp)
	if err != nil || siteStat.Size() < 64*1024 {
		return GeoUpdateResult{}, fmt.Errorf("下载的 geosite.dat 文件异常（体积过小）")
	}

	doSwap := func() error {
		if err := replaceFile(geoIPTmp, geoIPPath); err != nil {
			return fmt.Errorf("替换 geoip.dat 失败: %w", err)
		}
		if err := replaceFile(geoSiteTmp, geoSitePath); err != nil {
			return fmt.Errorf("替换 geosite.dat 失败: %w", err)
		}
		return nil
	}

	reloaded := false
	if swapFn != nil {
		reloaded, err = swapFn(doSwap)
		if err != nil {
			return GeoUpdateResult{}, err
		}
	} else if err := doSwap(); err != nil {
		return GeoUpdateResult{}, err
	}

	msg := fmt.Sprintf("规则库热更新成功 (geoip %.1f MB, geosite %.1f MB)",
		float64(ipStat.Size())/(1024*1024), float64(siteStat.Size())/(1024*1024))
	if reloaded {
		msg += "，已自动热重载 Xray 核心"
	}
	return GeoUpdateResult{
		GeoIPPath:   geoIPPath,
		GeoIPSize:   ipStat.Size(),
		GeoSitePath: geoSitePath,
		GeoSiteSize: siteStat.Size(),
		Reloaded:    reloaded,
		Message:     msg,
	}, nil
}

// CompareVersions compares two semver strings (with or without leading "v").
// Returns -1 if a < b, 0 if a == b, 1 if a > b.
func CompareVersions(a, b string) int {
	pa := parseVersionParts(a)
	pb := parseVersionParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseVersionParts(v string) [3]int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil {
			out[i] = n
		}
	}
	return out
}

func normalizeVerDisplay(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(v), "v") {
		return "v" + v
	}
	return v
}

// ParseSHA256Sums extracts the expected SHA-256 hex digest for assetName from a SHA256SUMS.txt file.
func ParseSHA256Sums(content string, assetName string) string {
	target := strings.ToLower(strings.TrimSpace(assetName))
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		hash := strings.TrimSpace(fields[0])
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if strings.ToLower(filepath.Base(name)) == target && len(hash) == 64 {
			return strings.ToLower(hash)
		}
	}
	return ""
}

// ExtractUpdateZip safely unpacks a release archive into stagingDir,
// blocking zip-slip traversal and never extracting user profile.yaml.
func ExtractUpdateZip(zipPath, stagingDir string) ([]string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	if err := os.MkdirAll(stagingDir, 0o755); err != nil {
		return nil, err
	}
	cleanStage := filepath.Clean(stagingDir)

	var extracted []string
	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := filepath.Clean(f.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			return nil, fmt.Errorf("拒绝非法压缩包路径: %s", f.Name)
		}
		// Never overwrite user's profile.yaml
		if strings.EqualFold(filepath.Base(name), "profile.yaml") {
			continue
		}

		dstPath := filepath.Join(cleanStage, name)
		rel, err := filepath.Rel(cleanStage, dstPath)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("压缩包路径越界: %s", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return nil, err
		}

		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		_, copyErr := io.Copy(out, rc)
		closeOutErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeOutErr != nil {
			return nil, closeOutErr
		}
		extracted = append(extracted, name)
	}
	return extracted, nil
}

// BuildUpdateScript generates the detached PowerShell helper script that waits for the
// old process to exit, replaces all staged binaries, cleans up, and relaunches the app.
func BuildUpdateScript(pid int, stagingDir, targetDir, exeName string, relaunchArgs []string) string {
	escPS := func(s string) string {
		return strings.ReplaceAll(s, "'", "''")
	}
	var quotedArgs []string
	for _, a := range relaunchArgs {
		quotedArgs = append(quotedArgs, fmt.Sprintf("'%s'", escPS(a)))
	}
	argListLine := "$relaunchArgs = @()"
	if len(quotedArgs) > 0 {
		argListLine = fmt.Sprintf("$relaunchArgs = @(%s)", strings.Join(quotedArgs, ", "))
	}

	return fmt.Sprintf(`$ErrorActionPreference = 'SilentlyContinue'
$oldPid = %d
$stagingDir = '%s'
$targetDir = '%s'
$exePath = Join-Path $targetDir '%s'
%s

# 1. Wait for old MyProxifier process to exit cleanly (up to 20s)
for ($i = 0; $i -lt 40; $i++) {
    if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 500
}

# 2. Copy all staged files over targetDir with retry loop (preserving profile.yaml)
if (Test-Path $stagingDir) {
    Get-ChildItem -Path $stagingDir -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($stagingDir.Length).TrimStart('\', '/')
        if ($rel -ieq 'profile.yaml') { return }
        $dst = Join-Path $targetDir $rel
        $dstDir = Split-Path -Parent $dst
        if ($dstDir -and -not (Test-Path $dstDir)) {
            New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
        }
        for ($retry = 0; $retry -lt 20; $retry++) {
            try {
                Copy-Item -LiteralPath $_.FullName -Destination $dst -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Milliseconds 400
            }
        }
    }
    Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
}

# 3. Relaunch updated MyProxifier.exe
if (Test-Path $exePath) {
    if ($relaunchArgs.Count -gt 0) {
        Start-Process -FilePath $exePath -ArgumentList $relaunchArgs -WorkingDirectory $targetDir
    } else {
        Start-Process -FilePath $exePath -WorkingDirectory $targetDir
    }
}

# 4. Self-cleanup
Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
`, pid, escPS(stagingDir), escPS(targetDir), escPS(exeName), argListLine)
}

func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// On Windows, os.Rename may fail if dst exists and is read-only or locked briefly; try remove+rename.
	_ = os.Remove(dst)
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// Final fallback: direct copy
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func httpGetBytes(ctx context.Context, url string, timeout time.Duration, dialers ...proxy.Dialer) ([]byte, error) {
	if len(dialers) == 0 {
		dialers = []proxy.Dialer{proxy.NewDirectDialer(15 * time.Second)}
	}
	var lastErr error
	for _, d := range dialers {
		if d == nil {
			continue
		}
		client := buildHTTPClient(d, timeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "MyProxifier-Updater")
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
			continue
		}
		return data, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无可用网络通道")
	}
	return nil, lastErr
}

func downloadFileWithProgress(
	ctx context.Context,
	url, dstPath string,
	hintTotal int64,
	onProgress func(downloaded, total int64),
	dialers ...proxy.Dialer,
) (string, error) {
	if len(dialers) == 0 {
		dialers = []proxy.Dialer{proxy.NewDirectDialer(15 * time.Second)}
	}
	var lastErr error
	for _, d := range dialers {
		if d == nil {
			continue
		}
		client := buildHTTPClient(d, 5*time.Minute)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "MyProxifier-Updater")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}

		total := resp.ContentLength
		if total <= 0 {
			total = hintTotal
		}
		out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = resp.Body.Close()
			return "", err
		}

		hasher := sha256.New()
		buf := make([]byte, 32*1024)
		var downloaded int64
		var lastEmit time.Time
		var copyErr error
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := out.Write(buf[:n]); werr != nil {
					copyErr = werr
					break
				}
				_, _ = hasher.Write(buf[:n])
				downloaded += int64(n)
				if onProgress != nil && (time.Since(lastEmit) >= 150*time.Millisecond || rerr == io.EOF) {
					onProgress(downloaded, total)
					lastEmit = time.Now()
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				copyErr = rerr
				break
			}
		}
		_ = resp.Body.Close()
		closeErr := out.Close()
		if copyErr != nil {
			lastErr = copyErr
			continue
		}
		if closeErr != nil {
			return "", closeErr
		}
		if onProgress != nil {
			onProgress(downloaded, total)
		}
		return hex.EncodeToString(hasher.Sum(nil)), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无可用网络通道")
	}
	return "", lastErr
}

func buildHTTPClient(d proxy.Dialer, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}
