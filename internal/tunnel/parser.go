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

// ParseLocalForwardSpec parses an OpenSSH -L specification:
//   - "localPort:remoteHost:remotePort"
//   - "bindAddr:localPort:remoteHost:remotePort"
//   - "[::1]:localPort:[::1]:remotePort"
func ParseLocalForwardSpec(spec string) (config.PortForwardConfig, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return config.PortForwardConfig{}, fmt.Errorf("端口转发规则为空")
	}
	parts := splitColonPreserveBrackets(spec)
	var bindAddr, localPortStr, remoteHost, remotePortStr string
	switch len(parts) {
	case 3:
		bindAddr = "127.0.0.1"
		localPortStr = parts[0]
		remoteHost = parts[1]
		remotePortStr = parts[2]
	case 4:
		bindAddr = strings.TrimSpace(parts[0])
		if bindAddr == "" {
			bindAddr = "127.0.0.1"
		} else if bindAddr == "*" {
			bindAddr = "0.0.0.0"
		}
		localPortStr = parts[1]
		remoteHost = parts[2]
		remotePortStr = parts[3]
	default:
		return config.PortForwardConfig{}, fmt.Errorf("格式应为 [本地IP:]本地端口:远端主机:远端端口")
	}

	localPort, err := strconv.Atoi(strings.TrimSpace(localPortStr))
	if err != nil || localPort <= 0 || localPort > 65535 {
		return config.PortForwardConfig{}, fmt.Errorf("无效的本地端口 %q", localPortStr)
	}
	remoteHost = strings.TrimSpace(remoteHost)
	if remoteHost == "" {
		return config.PortForwardConfig{}, fmt.Errorf("远端主机不能为空")
	}
	remotePort, err := strconv.Atoi(strings.TrimSpace(remotePortStr))
	if err != nil || remotePort <= 0 || remotePort > 65535 {
		return config.PortForwardConfig{}, fmt.Errorf("无效的远端端口 %q", remotePortStr)
	}

	return config.PortForwardConfig{
		BindAddr:   bindAddr,
		LocalPort:  localPort,
		RemoteHost: remoteHost,
		RemotePort: remotePort,
	}, nil
}

// ParseRemoteForwardSpec parses an OpenSSH -R specification:
//   - "remotePort:localHost:localPort"
//   - "remoteBindAddr:remotePort:localHost:localPort"
// Returned PortForwardConfig stores:
//   BindAddr   = remote bind address (default "127.0.0.1")
//   RemotePort = remote listen port on SSH server
//   RemoteHost = local target host (e.g. "127.0.0.1")
//   LocalPort  = local target port
func ParseRemoteForwardSpec(spec string) (config.PortForwardConfig, error) {
	fw, err := ParseLocalForwardSpec(spec)
	if err != nil {
		return config.PortForwardConfig{}, err
	}
	return config.PortForwardConfig{
		BindAddr:   fw.BindAddr,
		RemotePort: fw.LocalPort,
		RemoteHost: fw.RemoteHost,
		LocalPort:  fw.RemotePort,
	}, nil
}

// ParseSSHCommand parses an OpenSSH command string, a PowerShell .ps1 script containing
// an argument array (e.g. $tunnelArgs = @( "-L", ... )), or a .bat/.sh script containing ssh.
// baseDir, if non-empty, is used to resolve relative private key paths (-i) and $PSScriptRoot / %~dp0.
func ParseSSHCommand(input string, baseDir string) (config.TunnelConfig, error) {
	args, found := extractPowerShellSSHArgs(input)
	if !found {
		cmdLine := extractSSHLine(input)
		if cmdLine == "" {
			if wrapperTarget := extractWrapperScriptTarget(input); wrapperTarget != "" {
				return config.TunnelConfig{}, fmt.Errorf("检测到这是调用外部脚本 (%s) 的启动包装文件，请使用“选择本地脚本文件”导入，或直接粘贴目标 .ps1 脚本内容", wrapperTarget)
			}
			return config.TunnelConfig{}, fmt.Errorf("未在内容中找到有效的 ssh 命令或 PowerShell 参数数组")
		}
		args = splitShellArgs(cmdLine)
		if len(args) == 0 {
			return config.TunnelConfig{}, fmt.Errorf("空的 ssh 命令")
		}
		// Strip leading ssh / ssh.exe token
		first := strings.ToLower(filepath.Base(args[0]))
		if first == "ssh" || first == "ssh.exe" {
			args = args[1:]
		}
	}

	cfg := config.TunnelConfig{
		Enabled:            true,
		AutoConnect:        true,
		Port:               22,
		AuthType:           config.AuthTypeKey,
		LocalForwards:      []config.PortForwardConfig{},
		RemoteForwards:     []config.PortForwardConfig{},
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

		case arg == "-L" || strings.HasPrefix(arg, "-L"):
			val, err := takeValue("-L")
			if err != nil {
				return config.TunnelConfig{}, err
			}
			fw, err := ParseLocalForwardSpec(val)
			if err != nil {
				return config.TunnelConfig{}, fmt.Errorf("无效的 -L 端口转发参数 %q: %w", val, err)
			}
			cfg.LocalForwards = append(cfg.LocalForwards, fw)

		case arg == "-R" || strings.HasPrefix(arg, "-R"):
			val, err := takeValue("-R")
			if err != nil {
				return config.TunnelConfig{}, err
			}
			rfw, err := ParseRemoteForwardSpec(val)
			if err != nil {
				return config.TunnelConfig{}, fmt.Errorf("无效的 -R 远程转发参数 %q: %w", val, err)
			}
			cfg.RemoteForwards = append(cfg.RemoteForwards, rfw)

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
			cfg.PrivateKeyPath = expandScriptPath(val, baseDir)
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
			parseSSHOption(val, baseDir, &cfg)

		case arg == "-F" || arg == "-J" || arg == "-W" || arg == "-b" || arg == "-c" || arg == "-m":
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

// ParseSSHFile reads a .ps1 / .bat / .cmd / .sh / .txt file and parses the SSH tunnel configuration inside.
// If the selected file is a .bat/.cmd launcher wrapper calling a PowerShell script via -File (e.g. Start-Tunnel.bat),
// ParseSSHFile automatically follows and parses the referenced script.
func ParseSSHFile(filePath string) (config.TunnelConfig, error) {
	return parseSSHFileDepth(filePath, 0)
}

func parseSSHFileDepth(filePath string, depth int) (config.TunnelConfig, error) {
	if depth > 3 {
		return config.TunnelConfig{}, fmt.Errorf("脚本嵌套调用层数过多: %s", filePath)
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return config.TunnelConfig{}, fmt.Errorf("读取文件失败: %w", err)
	}
	content := string(raw)
	baseDir := filepath.Dir(filePath)

	cfg, parseErr := ParseSSHCommand(content, baseDir)
	if parseErr == nil {
		return cfg, nil
	}

	// Follow wrapper scripts such as Start-Tunnel.bat -> powershell ... -File "%~dp0SSH-Tunnel.ps1"
	if target := extractWrapperScriptTarget(content); target != "" {
		resolved := expandScriptPath(target, baseDir)
		if resolved != "" && !strings.EqualFold(filepath.Clean(resolved), filepath.Clean(filePath)) {
			if _, statErr := os.Stat(resolved); statErr == nil {
				return parseSSHFileDepth(resolved, depth+1)
			}
			return config.TunnelConfig{}, fmt.Errorf("包装脚本引用了 %q，但未找到该文件 (%s)", target, resolved)
		}
	}

	return config.TunnelConfig{}, parseErr
}

// extractPowerShellSSHArgs scans a PowerShell script for array literals like:
//
//	$tunnelArgs = @( "-L", "5432:172.17.31.15:5432", ..., "root@host", "-p", "22", "-i", "$PSScriptRoot\key.pem" )
//
// and returns the parsed argument tokens if the array looks like SSH CLI arguments.
func extractPowerShellSSHArgs(input string) ([]string, bool) {
	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	searchFrom := 0
	for {
		idx := strings.Index(normalized[searchFrom:], "@(")
		if idx < 0 {
			return nil, false
		}
		start := searchFrom + idx + 2
		end, ok := findMatchingParen(normalized, start)
		if !ok {
			return nil, false
		}
		tokens := parsePowerShellArrayTokens(normalized[start:end])
		if looksLikeSSHArgs(tokens) {
			return tokens, true
		}
		searchFrom = end + 1
		if searchFrom >= len(normalized) {
			return nil, false
		}
	}
}

func findMatchingParen(s string, start int) (int, bool) {
	depth := 1
	var quote byte
	inComment := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}
		if quote != 0 {
			if c == '`' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				// Handle PowerShell doubled quote escape inside single/double quotes
				if i+1 < len(s) && s[i+1] == quote {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '#':
			inComment = true
		case '"', '\'':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return -1, false
}

func parsePowerShellArrayTokens(body string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	inToken := false
	inComment := false

	flush := func() {
		if inToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inToken = false
		}
	}

	for i := 0; i < len(body); i++ {
		c := body[i]
		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}
		if quote != 0 {
			if c == '`' && quote == '"' && i+1 < len(body) {
				i++
				cur.WriteByte(body[i])
				continue
			}
			if c == quote {
				if i+1 < len(body) && body[i+1] == quote {
					i++
					cur.WriteByte(c)
					continue
				}
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '#':
			flush()
			inComment = true
		case '"', '\'':
			quote = c
			inToken = true
		case ',', ' ', '\t', '\n', '\r', ';':
			flush()
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	flush()
	return tokens
}

func looksLikeSSHArgs(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	hasSSHForwardOrAuth := false
	hasHost := false
	hasUserFlag := false
	for _, tok := range tokens {
		if tok == "-L" || tok == "-D" || tok == "-i" || tok == "-p" || tok == "-o" || tok == "-N" ||
			strings.HasPrefix(tok, "-L") || strings.HasPrefix(tok, "-D") {
			hasSSHForwardOrAuth = true
		}
		if tok == "-l" || strings.HasPrefix(tok, "-l") {
			hasUserFlag = true
		}
		if !strings.HasPrefix(tok, "-") && strings.Contains(tok, "@") {
			hasHost = true
		}
	}
	return hasSSHForwardOrAuth && (hasHost || hasUserFlag)
}

func extractWrapperScriptTarget(input string) string {
	lines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "rem ") || strings.HasPrefix(trimmed, "::") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		args := splitShellArgs(trimmed)
		for i := 0; i < len(args); i++ {
			aLower := strings.ToLower(args[i])
			if (aLower == "-file" || aLower == "-f") && i+1 < len(args) {
				cand := strings.TrimSpace(args[i+1])
				if strings.HasSuffix(strings.ToLower(cand), ".ps1") {
					return cand
				}
			}
			if aLower == "call" && i+1 < len(args) {
				cand := strings.TrimSpace(args[i+1])
				cLower := strings.ToLower(cand)
				if strings.HasSuffix(cLower, ".bat") || strings.HasSuffix(cLower, ".cmd") || strings.HasSuffix(cLower, ".ps1") {
					return cand
				}
			}
		}
	}
	return ""
}

func expandScriptPath(val, baseDir string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	lower := strings.ToLower(val)
	var rel string
	matchedPrefix := false
	for _, prefix := range []string{"${psscriptroot}", "$psscriptroot", "%~dp0"} {
		if strings.HasPrefix(lower, prefix) {
			rel = strings.TrimLeft(val[len(prefix):], `\/`)
			matchedPrefix = true
			break
		}
	}
	if matchedPrefix {
		if baseDir != "" {
			return filepath.Clean(filepath.Join(baseDir, rel))
		}
		return filepath.Clean(rel)
	}
	if strings.HasPrefix(val, `~\`) || strings.HasPrefix(val, `~/`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Clean(filepath.Join(home, val[2:]))
		}
	}
	if baseDir != "" && !filepath.IsAbs(val) {
		return filepath.Clean(filepath.Join(baseDir, val))
	}
	return val
}

func joinContinuedLines(input string) []string {
	rawLines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	var out []string
	var buf strings.Builder
	continuing := false
	for _, raw := range rawLines {
		trimmedRight := strings.TrimRight(raw, " \t")
		trimmed := strings.TrimSpace(trimmedRight)
		if !continuing {
			if trimmed == "" {
				continue
			}
			lower := strings.ToLower(trimmed)
			if strings.HasPrefix(lower, "rem ") || strings.HasPrefix(trimmed, "::") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(lower, "@echo") {
				continue
			}
		}
		hasCont := strings.HasSuffix(trimmedRight, "`") || strings.HasSuffix(trimmedRight, "^") || strings.HasSuffix(trimmedRight, `\`)
		if hasCont {
			part := strings.TrimSpace(trimmedRight[:len(trimmedRight)-1])
			if buf.Len() > 0 && part != "" {
				buf.WriteByte(' ')
			}
			buf.WriteString(part)
			continuing = true
			continue
		}
		if continuing {
			if buf.Len() > 0 && trimmed != "" {
				buf.WriteByte(' ')
			}
			buf.WriteString(trimmed)
			out = append(out, buf.String())
			buf.Reset()
			continuing = false
		} else {
			out = append(out, trimmed)
		}
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
	}
	return out
}

func extractSSHLine(input string) string {
	lines := joinContinuedLines(input)
	for _, line := range lines {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "@"))
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "ssh ") || strings.HasPrefix(lower, "ssh.exe ") {
			return trimmed
		}
		if idx := strings.Index(lower, " ssh "); idx >= 0 {
			return strings.TrimSpace(trimmed[idx+1:])
		}
		if idx := strings.Index(lower, " ssh.exe "); idx >= 0 {
			return strings.TrimSpace(trimmed[idx+1:])
		}
	}
	// If single-line input doesn't start with ssh but looks like ssh flags (e.g. pasted flags directly)
	if len(lines) == 1 {
		toks := splitShellArgs(lines[0])
		if looksLikeSSHArgs(toks) {
			return lines[0]
		}
	}
	return ""
}

func parseSSHOption(opt string, baseDir string, cfg *config.TunnelConfig) {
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
			cfg.PrivateKeyPath = expandScriptPath(v, baseDir)
			cfg.AuthType = config.AuthTypeKey
		}
	}
}

func splitColonPreserveBrackets(s string) []string {
	var parts []string
	var cur strings.Builder
	bracketDepth := 0
	for _, r := range s {
		switch r {
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ':':
			if bracketDepth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	parts = append(parts, cur.String())
	return parts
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
