package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"myproxifier/internal/config"
)

// ParseSSHCommand parses an OpenSSH command string (or a .bat file containing one)
// such as:
//   ssh -D 127.0.0.1:11080 -N -C -o ServerAliveInterval=60 admin@1.2.3.4 -p 2222 -i id_ed25519
// baseDir, if non-empty, is used to resolve relative private key paths (-i).
func ParseSSHCommand(input string, baseDir string) (config.TunnelConfig, error) {
	cmdLine := extractSSHLine(input)
	if cmdLine == "" {
		return config.TunnelConfig{}, fmt.Errorf("未在内容中找到有效的 ssh 命令")
	}

	args := splitShellArgs(cmdLine)
	if len(args) == 0 {
		return config.TunnelConfig{}, fmt.Errorf("空的 ssh 命令")
	}
	// Strip leading ssh / ssh.exe token
	first := strings.ToLower(filepath.Base(args[0]))
	if first == "ssh" || first == "ssh.exe" {
		args = args[1:]
	}

	cfg := config.TunnelConfig{
		Enabled:            true,
		AutoConnect:        true,
		Port:               22,
		AuthType:           config.AuthTypeKey,
		KeepaliveInterval:  60,
		KeepaliveMaxMissed: 3,
		AutoReconnect:      true,
		ReconnectDelaySec:  5,
		HostKeyPolicy:      config.HostKeyPolicyTOFU,
	}

	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}

		takeValue := func(flag string) (string, error) {
			if len(arg) > len(flag) {
				return arg[len(flag):], nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("参数 %s 缺少值", flag)
			}
			i++
			return args[i], nil
		}

		switch {
		case arg == "-D" || strings.HasPrefix(arg, "-D"):
			val, err := takeValue("-D")
			if err != nil {
				return config.TunnelConfig{}, err
			}
			cfg.ExposeLocalSocks = true
			if strings.Contains(val, ":") {
				cfg.LocalSocksAddr = val
			} else {
				cfg.LocalSocksAddr = "127.0.0.1:" + val
			}

		case arg == "-p" || strings.HasPrefix(arg, "-p"):
			val, err := takeValue("-p")
			if err != nil {
				return config.TunnelConfig{}, err
			}
			p, err := strconv.Atoi(val)
			if err != nil || p <= 0 || p > 65535 {
				return config.TunnelConfig{}, fmt.Errorf("无效的 SSH 端口: %q", val)
			}
			cfg.Port = p

		case arg == "-i" || strings.HasPrefix(arg, "-i"):
			val, err := takeValue("-i")
			if err != nil {
				return config.TunnelConfig{}, err
			}
			if baseDir != "" && !filepath.IsAbs(val) {
				val = filepath.Join(baseDir, val)
			}
			cfg.PrivateKeyPath = val
			cfg.AuthType = config.AuthTypeKey

		case arg == "-l" || strings.HasPrefix(arg, "-l"):
			val, err := takeValue("-l")
			if err != nil {
				return config.TunnelConfig{}, err
			}
			cfg.Username = val

		case arg == "-o" || strings.HasPrefix(arg, "-o"):
			val, err := takeValue("-o")
			if err != nil {
				return config.TunnelConfig{}, err
			}
			parseSSHOption(val, &cfg)

		case arg == "-F" || arg == "-J" || arg == "-L" || arg == "-R" || arg == "-W" || arg == "-b" || arg == "-c" || arg == "-m":
			// Known value-taking flags we skip cleanly
			if i+1 < len(args) {
				i++
			}

		default:
			// Boolean flags like -N, -C, -f, -T, -v, -4, -6, -NCf etc. are ignored cleanly.
		}
	}

	if len(positional) == 0 {
		return config.TunnelConfig{}, fmt.Errorf("未能解析到 SSH 主机地址 (例如 user@host)")
	}
	dest := positional[0]
	if at := strings.LastIndex(dest, "@"); at >= 0 {
		if cfg.Username == "" {
			cfg.Username = dest[:at]
		}
		cfg.Host = dest[at+1:]
	} else {
		cfg.Host = dest
	}
	if cfg.Host == "" {
		return config.TunnelConfig{}, fmt.Errorf("SSH 主机地址为空")
	}
	if cfg.PrivateKeyPath == "" {
		cfg.AuthType = config.AuthTypePassword
	}
	if cfg.Name == "" {
		if cfg.Username != "" {
			cfg.Name = fmt.Sprintf("%s@%s:%d", cfg.Username, cfg.Host, cfg.Port)
		} else {
			cfg.Name = fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
		}
	}
	return cfg, nil
}

// ParseSSHFile reads a .bat / .cmd / .sh / .txt file and parses the first ssh command inside.
func ParseSSHFile(filePath string) (config.TunnelConfig, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return config.TunnelConfig{}, fmt.Errorf("读取文件失败: %w", err)
	}
	return ParseSSHCommand(string(raw), filepath.Dir(filePath))
}

func extractSSHLine(input string) string {
	lines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "rem ") || strings.HasPrefix(trimmed, "::") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(lower, "@echo") {
			continue
		}
		// Strip leading @ or "start /b " prefix if present in bat scripts
		trimmed = strings.TrimPrefix(trimmed, "@")
		trimmed = strings.TrimSpace(trimmed)
		if strings.HasPrefix(strings.ToLower(trimmed), "ssh ") || strings.HasPrefix(strings.ToLower(trimmed), "ssh.exe ") {
			return trimmed
		}
		if idx := strings.Index(strings.ToLower(trimmed), "ssh "); idx >= 0 {
			return trimmed[idx:]
		}
	}
	return strings.TrimSpace(input)
}

func parseSSHOption(opt string, cfg *config.TunnelConfig) {
	parts := strings.SplitN(opt, "=", 2)
	if len(parts) != 2 {
		parts = strings.Fields(opt)
		if len(parts) != 2 {
			return
		}
	}
	k := strings.ToLower(strings.TrimSpace(parts[0]))
	v := strings.TrimSpace(parts[1])
	switch k {
	case "serveraliveinterval":
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.KeepaliveInterval = n
		}
	case "serveralivecountmax":
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.KeepaliveMaxMissed = n
		}
	case "stricthostkeychecking":
		if strings.ToLower(v) == "no" {
			cfg.HostKeyPolicy = config.HostKeyPolicyInsecure
		}
	case "port":
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			cfg.Port = n
		}
	case "user":
		if cfg.Username == "" {
			cfg.Username = v
		}
	case "identityfile":
		if cfg.PrivateKeyPath == "" {
			cfg.PrivateKeyPath = v
			cfg.AuthType = config.AuthTypeKey
		}
	}
}

func splitShellArgs(s string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	inToken := false

	for _, r := range s {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch {
		case r == '"' || r == '\'':
			quote = r
			inToken = true
		case unicode.IsSpace(r):
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}
