package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"myproxifier/internal/config"
)

// ParseOpenSSHConfigFile reads ~/.ssh/config (or any specified OpenSSH config file)
// and converts each concrete Host block into a TunnelConfig.
func ParseOpenSSHConfigFile(path string) ([]config.TunnelConfig, error) {
	if strings.TrimSpace(path) == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("无法定位用户目录: %w", err)
		}
		path = filepath.Join(home, ".ssh", "config")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 OpenSSH 配置文件 %s 失败: %w", path, err)
	}
	homeDir, _ := os.UserHomeDir()
	return ParseOpenSSHConfig(string(raw), homeDir)
}

// ParseOpenSSHConfig parses OpenSSH client config text into TunnelConfig items.
func ParseOpenSSHConfig(content string, homeDir string) ([]config.TunnelConfig, error) {
	type rawBlock struct {
		alias string
		cfg   config.TunnelConfig
	}

	defaults := config.TunnelConfig{
		Port:               22,
		KeepaliveInterval:  60,
		KeepaliveMaxMissed: 3,
		AutoReconnect:      true,
		ReconnectDelaySec:  5,
		HostKeyPolicy:      config.HostKeyPolicyTOFU,
	}

	var blocks []*rawBlock
	var current *rawBlock
	inWildcard := false

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Split key and value by whitespace or '='
		var key, val string
		if eq := strings.IndexByte(line, '='); eq > 0 && !strings.ContainsAny(line[:eq], " \t") {
			key = strings.ToLower(strings.TrimSpace(line[:eq]))
			val = strings.TrimSpace(line[eq+1:])
		} else {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key = strings.ToLower(fields[0])
			val = strings.TrimSpace(line[len(fields[0]):])
		}
		val = strings.Trim(val, `"'`)

		if key == "host" {
			// Skip wildcard-only sections (record into defaults if "*")
			aliases := strings.Fields(val)
			if len(aliases) == 0 {
				current = nil
				inWildcard = false
				continue
			}
			first := aliases[0]
			if strings.ContainsAny(first, "*?") {
				current = nil
				inWildcard = (first == "*")
				continue
			}
			inWildcard = false
			b := &rawBlock{
				alias: first,
				cfg: config.TunnelConfig{
					Name:               first,
					Group:              "ssh-config",
					Enabled:            true,
					AutoConnect:        false,
					Host:               first,
					Port:               defaults.Port,
					Username:           defaults.Username,
					PrivateKeyPath:     defaults.PrivateKeyPath,
					AuthType:           config.AuthTypeKey,
					LocalForwards:      []config.PortForwardConfig{},
					RemoteForwards:     []config.PortForwardConfig{},
					KeepaliveInterval:  defaults.KeepaliveInterval,
					KeepaliveMaxMissed: defaults.KeepaliveMaxMissed,
					AutoReconnect:      true,
					ReconnectDelaySec:  5,
					HostKeyPolicy:      config.HostKeyPolicyTOFU,
				},
			}
			blocks = append(blocks, b)
			current = b
			continue
		}

		target := &defaults
		if current != nil {
			target = &current.cfg
		} else if !inWildcard {
			continue
		}

		switch key {
		case "hostname":
			target.Host = val
		case "user":
			target.Username = val
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				target.Port = p
			}
		case "identityfile":
			p := val
			if (strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`)) && homeDir != "" {
				p = filepath.Join(homeDir, p[2:])
			}
			target.PrivateKeyPath = filepath.Clean(p)
			target.AuthType = config.AuthTypeKey
		case "serveraliveinterval":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				target.KeepaliveInterval = n
			}
		case "serveralivecountmax":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				target.KeepaliveMaxMissed = n
			}
		case "dynamicforward":
			target.ExposeLocalSocks = true
			if strings.Contains(val, ":") {
				target.LocalSocksAddr = val
			} else {
				target.LocalSocksAddr = "127.0.0.1:" + val
			}
		case "localforward":
			// OpenSSH config syntax: LocalForward [bind_address:]port host:hostport
			parts := strings.Fields(val)
			if len(parts) == 2 {
				if fw, err := ParseLocalForwardSpec(parts[0] + ":" + parts[1]); err == nil {
					target.LocalForwards = append(target.LocalForwards, fw)
				}
			}
		case "remoteforward":
			// OpenSSH config syntax: RemoteForward [bind_address:]port host:hostport
			parts := strings.Fields(val)
			if len(parts) == 2 {
				if rfw, err := ParseRemoteForwardSpec(parts[0] + ":" + parts[1]); err == nil {
					target.RemoteForwards = append(target.RemoteForwards, rfw)
				}
			}
		}
	}

	var out []config.TunnelConfig
	for _, b := range blocks {
		if strings.TrimSpace(b.cfg.Host) == "" {
			continue
		}
		if b.cfg.PrivateKeyPath == "" {
			b.cfg.AuthType = config.AuthTypePassword
		}
		out = append(out, b.cfg)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("未在 OpenSSH 配置文件中找到有效 Host 条目")
	}
	return out, nil
}
