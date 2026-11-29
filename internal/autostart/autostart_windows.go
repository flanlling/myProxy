//go:build windows

package autostart

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
)

const TaskName = "MyProxifier"

// IsEnabled checks whether the MyProxifier Windows Task Scheduler logon task exists.
func IsEnabled() bool {
	cmd := exec.Command("schtasks.exe", "/Query", "/TN", TaskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

// SetEnabled creates or removes the elevated Windows Task Scheduler logon task.
func SetEnabled(enabled bool) error {
	if enabled {
		return Enable("")
	}
	return Disable()
}

// Enable registers an elevated ONLOGON scheduled task so MyProxifier starts silently
// minimized to the system tray on Windows boot without a UAC prompt.
func Enable(exePath string) error {
	if strings.TrimSpace(exePath) == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return fmt.Errorf("获取程序路径失败: %w", err)
		}
	}
	exePath = filepath.Clean(exePath)
	workDir := filepath.Dir(exePath)

	userID := currentWindowsUserID()
	xmlText := BuildTaskXML(exePath, "--minimized", workDir, userID)
	xmlBytes := EncodeUTF16LEWithBOM(xmlText)

	tmpFile, err := os.CreateTemp("", "myproxifier-autostart-*.xml")
	if err != nil {
		return fmt.Errorf("创建计划任务配置临时文件失败: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(xmlBytes); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入计划任务配置失败: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("保存计划任务配置失败: %w", err)
	}

	cmd := exec.Command("schtasks.exe", "/Create", "/TN", TaskName, "/XML", tmpPath, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "access is denied") || strings.Contains(msg, "拒绝访问") {
			return fmt.Errorf("开启开机自启动需要管理员权限（用于配置免 UAC 提权的计划任务），请以管理员身份运行本软件")
		}
		if msg != "" {
			return fmt.Errorf("创建 Windows 计划任务失败: %s (%w)", msg, err)
		}
		return fmt.Errorf("创建 Windows 计划任务失败: %w", err)
	}
	return nil
}

// Disable removes the MyProxifier Windows Task Scheduler logon task if present.
func Disable() error {
	if !IsEnabled() {
		return nil
	}
	cmd := exec.Command("schtasks.exe", "/Delete", "/TN", TaskName, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "cannot find") || strings.Contains(msg, "找不到") {
			return nil
		}
		if strings.Contains(lower, "access is denied") || strings.Contains(msg, "拒绝访问") {
			return fmt.Errorf("关闭开机自启动需要管理员权限，请以管理员身份运行本软件")
		}
		if msg != "" {
			return fmt.Errorf("删除 Windows 计划任务失败: %s (%w)", msg, err)
		}
		return fmt.Errorf("删除 Windows 计划任务失败: %w", err)
	}
	return nil
}

// BuildTaskXML generates a Windows Task Scheduler 1.2 XML definition that runs
// MyProxifier elevated at user logon, on both AC and battery power, with no 72h kill timeout.
func BuildTaskXML(exePath, args, workDir, userID string) string {
	escExe := xmlEscape(exePath)
	escArgs := xmlEscape(args)
	escDir := xmlEscape(workDir)
	escUser := xmlEscape(userID)

	userTriggerBlock := ""
	principalUserBlock := ""
	if escUser != "" {
		userTriggerBlock = fmt.Sprintf("\n      <UserId>%s</UserId>", escUser)
		principalUserBlock = fmt.Sprintf("\n      <UserId>%s</UserId>", escUser)
	}

	argsBlock := ""
	if escArgs != "" {
		argsBlock = fmt.Sprintf("\n      <Arguments>%s</Arguments>", escArgs)
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>MyProxifier 开机自动启动（免 UAC 提权静默启动至系统托盘）</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>%s
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">%s
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>%s
      <WorkingDirectory>%s</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`, userTriggerBlock, principalUserBlock, escExe, argsBlock, escDir)
}

// EncodeUTF16LEWithBOM encodes a UTF-8 string into UTF-16LE with leading BOM (required by schtasks /XML).
func EncodeUTF16LEWithBOM(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, 2+len(u16)*2)
	buf[0] = 0xFF
	buf[1] = 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[2+i*2:], v)
	}
	return buf
}

func currentWindowsUserID() string {
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
		return strings.TrimSpace(u.Username)
	}
	dom := strings.TrimSpace(os.Getenv("USERDOMAIN"))
	usr := strings.TrimSpace(os.Getenv("USERNAME"))
	if dom != "" && usr != "" {
		return dom + `\` + usr
	}
	return usr
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
