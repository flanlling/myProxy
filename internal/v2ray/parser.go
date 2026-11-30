package v2ray

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"myproxifier/internal/config"
	"myproxifier/internal/proxy"
)

// ParseShareLinks parses one or more V2RayN share URIs (vmess://, vless://, trojan://, ss://)
// or a Base64-encoded subscription payload into V2RayNode entries.
func ParseShareLinks(raw string) ([]config.V2RayNode, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, errors.New("输入内容为空")
	}

	// If no known scheme is directly present, attempt Base64 decode (standard V2RayN subscription format).
	if !containsAnyScheme(text) {
		if decoded, err := decodeFlexibleBase64(text); err == nil && containsAnyScheme(string(decoded)) {
			text = string(decoded)
		}
	}

	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var nodes []config.V2RayNode
	var lastErr error

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		var (
			node config.V2RayNode
			err  error
		)
		switch {
		case strings.HasPrefix(lower, "vmess://"):
			node, err = parseVMess(line)
		case strings.HasPrefix(lower, "vless://"):
			node, err = parseVLESS(line)
		case strings.HasPrefix(lower, "trojan://"):
			node, err = parseTrojan(line)
		case strings.HasPrefix(lower, "ss://"):
			node, err = parseShadowsocks(line)
		default:
			continue
		}
		if err != nil {
			lastErr = err
			continue
		}
		if node.ID == "" {
			node.ID = "v2-" + uuid.NewString()[:8]
		}
		nodes = append(nodes, node)
	}

	if len(nodes) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("未解析到有效节点: %w", lastErr)
		}
		return nil, errors.New("未识别到有效的 vmess://、vless://、trojan:// 或 ss:// 分享链接")
	}
	return nodes, nil
}

// ParseXrayJSON imports proxy outbounds from a standard V2Ray/Xray config.json file.
func ParseXrayJSON(raw []byte) ([]config.V2RayNode, error) {
	var doc struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("解析 Xray JSON 失败: %w", err)
	}
	var nodes []config.V2RayNode
	for idx, obRaw := range doc.Outbounds {
		var meta struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Settings struct {
				Vnext []struct {
					Address string `json:"address"`
					Port    int    `json:"port"`
				} `json:"vnext"`
				Servers []struct {
					Address string `json:"address"`
					Port    int    `json:"port"`
				} `json:"servers"`
			} `json:"settings"`
		}
		if err := json.Unmarshal(obRaw, &meta); err != nil {
			continue
		}
		proto := strings.ToLower(meta.Protocol)
		if proto == "" || proto == "freedom" || proto == "blackhole" || proto == "dns" {
			continue
		}
		addr, port := "", 0
		if len(meta.Settings.Vnext) > 0 {
			addr = meta.Settings.Vnext[0].Address
			port = meta.Settings.Vnext[0].Port
		} else if len(meta.Settings.Servers) > 0 {
			addr = meta.Settings.Servers[0].Address
			port = meta.Settings.Servers[0].Port
		}
		name := meta.Tag
		if name == "" {
			name = fmt.Sprintf("Xray-%s-%d", proto, idx+1)
		}
		nodes = append(nodes, config.V2RayNode{
			ID:              "v2-" + uuid.NewString()[:8],
			Name:            name,
			Protocol:        "raw",
			Address:         addr,
			Port:            port,
			RawOutboundJSON: string(obRaw),
		})
	}
	if len(nodes) == 0 {
		return nil, errors.New("未在 JSON 中找到可用的代理 outbound 节点")
	}
	return nodes, nil
}

// FetchSubscription downloads a remote V2RayN subscription URL and parses its nodes.
func FetchSubscription(ctx context.Context, subURL string, dialer proxy.Dialer) ([]config.V2RayNode, error) {
	transport := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if dialer != nil {
		transport.DialContext = dialer.DialContext
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   20 * time.Second,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(subURL), nil)
	if err != nil {
		return nil, fmt.Errorf("无效的订阅地址: %w", err)
	}
	req.Header.Set("User-Agent", "v2rayN/6.0 MyProxifier/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取订阅失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("订阅服务器返回异常状态码: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("读取订阅内容失败: %w", err)
	}
	if nodes, err := ParseShareLinks(string(body)); err == nil {
		return nodes, nil
	}
	if nodes, err := ParseClashYAML(body); err == nil {
		return nodes, nil
	}
	return ParseXrayJSON(body)
}

// ExportShareLink serializes a V2RayNode back into a V2RayN-compatible share URI.
func ExportShareLink(n config.V2RayNode) (string, error) {
	switch strings.ToLower(n.Protocol) {
	case "vmess":
		m := map[string]interface{}{
			"v":    "2",
			"ps":   n.Name,
			"add":  n.Address,
			"port": strconv.Itoa(n.Port),
			"id":   n.UUID,
			"aid":  strconv.Itoa(n.AlterID),
			"scy":  defaultStr(n.Security, "auto"),
			"net":  defaultStr(n.Network, "tcp"),
			"type": defaultStr(n.HeaderType, "none"),
			"host": n.Host,
			"path": n.Path,
			"tls":  n.TLS,
			"sni":  n.SNI,
			"alpn": n.ALPN,
			"fp":   n.Fingerprint,
		}
		b, err := json.Marshal(m)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(b), nil

	case "vless":
		q := url.Values{}
		q.Set("encryption", defaultStr(n.Security, "none"))
		q.Set("type", defaultStr(n.Network, "tcp"))
		if n.TLS != "" {
			q.Set("security", n.TLS)
		}
		if n.Flow != "" {
			q.Set("flow", n.Flow)
		}
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.Fingerprint != "" {
			q.Set("fp", n.Fingerprint)
		}
		if n.Host != "" {
			q.Set("host", n.Host)
		}
		if n.Path != "" {
			if n.Network == "grpc" {
				q.Set("serviceName", n.Path)
			} else {
				q.Set("path", n.Path)
			}
		}
		if n.PublicKey != "" {
			q.Set("pbk", n.PublicKey)
		}
		if n.ShortID != "" {
			q.Set("sid", n.ShortID)
		}
		if n.SpiderX != "" {
			q.Set("spx", n.SpiderX)
		}
		if n.ALPN != "" {
			q.Set("alpn", n.ALPN)
		}
		if n.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		u := &url.URL{
			Scheme:   "vless",
			User:     url.User(n.UUID),
			Host:     net.JoinHostPort(n.Address, strconv.Itoa(n.Port)),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil

	case "trojan":
		q := url.Values{}
		q.Set("security", defaultStr(n.TLS, "tls"))
		q.Set("type", defaultStr(n.Network, "tcp"))
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.Fingerprint != "" {
			q.Set("fp", n.Fingerprint)
		}
		if n.Host != "" {
			q.Set("host", n.Host)
		}
		if n.Path != "" {
			if n.Network == "grpc" {
				q.Set("serviceName", n.Path)
			} else {
				q.Set("path", n.Path)
			}
		}
		if n.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		u := &url.URL{
			Scheme:   "trojan",
			User:     url.User(n.UUID),
			Host:     net.JoinHostPort(n.Address, strconv.Itoa(n.Port)),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil

	case "shadowsocks":
		cred := base64.RawURLEncoding.EncodeToString([]byte(n.Security + ":" + n.UUID))
		u := &url.URL{
			Scheme:   "ss",
			User:     url.User(cred),
			Host:     net.JoinHostPort(n.Address, strconv.Itoa(n.Port)),
			Fragment: n.Name,
		}
		return u.String(), nil

	default:
		return "", fmt.Errorf("协议 %q 不支持导出为分享链接", n.Protocol)
	}
}

func parseVMess(uri string) (config.V2RayNode, error) {
	payload := strings.TrimPrefix(uri, "vmess://")
	payload = strings.TrimPrefix(payload, "VMESS://")
	raw, err := decodeFlexibleBase64(payload)
	if err != nil {
		return config.V2RayNode{}, fmt.Errorf("vmess Base64 解码失败: %w", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return config.V2RayNode{}, fmt.Errorf("vmess JSON 解析失败: %w", err)
	}
	addr := getStr(m, "add")
	port := getInt(m, "port")
	uid := getStr(m, "id")
	if addr == "" || port <= 0 || uid == "" {
		return config.V2RayNode{}, errors.New("vmess 缺少 add/port/id 必填字段")
	}
	name := getStr(m, "ps")
	if name == "" {
		name = fmt.Sprintf("VMess %s:%d", addr, port)
	}
	tlsVal := strings.ToLower(getStr(m, "tls"))
	if tlsVal == "none" {
		tlsVal = ""
	}
	return config.V2RayNode{
		Name:          name,
		Protocol:      "vmess",
		Address:       addr,
		Port:          port,
		UUID:          uid,
		AlterID:       getInt(m, "aid"),
		Security:      defaultStr(getStr(m, "scy"), "auto"),
		Network:       defaultStr(strings.ToLower(getStr(m, "net")), "tcp"),
		HeaderType:    getStr(m, "type"),
		Host:          getStr(m, "host"),
		Path:          getStr(m, "path"),
		TLS:           tlsVal,
		SNI:           getStr(m, "sni"),
		ALPN:          getStr(m, "alpn"),
		Fingerprint:   getStr(m, "fp"),
		AllowInsecure: getStr(m, "skip-cert-verify") == "true" || getStr(m, "allowInsecure") == "1",
	}, nil
}

func parseVLESS(uri string) (config.V2RayNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return config.V2RayNode{}, fmt.Errorf("vless URI 解析失败: %w", err)
	}
	uid := u.User.Username()
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	if host == "" || port <= 0 || uid == "" {
		return config.V2RayNode{}, errors.New("vless 缺少 uuid/host/port")
	}
	q := u.Query()
	netType := defaultStr(strings.ToLower(q.Get("type")), "tcp")
	pathVal := q.Get("path")
	if netType == "grpc" && pathVal == "" {
		pathVal = q.Get("serviceName")
	}
	sec := strings.ToLower(q.Get("security"))
	if sec == "none" {
		sec = ""
	}
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("VLESS %s:%d", host, port)
	}
	return config.V2RayNode{
		Name:          name,
		Protocol:      "vless",
		Address:       host,
		Port:          port,
		UUID:          uid,
		Security:      defaultStr(q.Get("encryption"), "none"),
		Flow:          q.Get("flow"),
		Network:       netType,
		HeaderType:    q.Get("headerType"),
		Host:          defaultStr(q.Get("host"), q.Get("authority")),
		Path:          pathVal,
		TLS:           sec,
		SNI:           q.Get("sni"),
		Fingerprint:   q.Get("fp"),
		ALPN:          q.Get("alpn"),
		AllowInsecure: q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true"),
		PublicKey:     q.Get("pbk"),
		ShortID:       q.Get("sid"),
		SpiderX:       q.Get("spx"),
	}, nil
}

func parseTrojan(uri string) (config.V2RayNode, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return config.V2RayNode{}, fmt.Errorf("trojan URI 解析失败: %w", err)
	}
	pass := u.User.Username()
	if p, has := u.User.Password(); has {
		pass = pass + ":" + p
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	if host == "" || port <= 0 || pass == "" {
		return config.V2RayNode{}, errors.New("trojan 缺少密码或地址")
	}
	q := u.Query()
	netType := defaultStr(strings.ToLower(q.Get("type")), "tcp")
	pathVal := q.Get("path")
	if netType == "grpc" && pathVal == "" {
		pathVal = q.Get("serviceName")
	}
	sec := defaultStr(strings.ToLower(q.Get("security")), "tls")
	if sec == "none" {
		sec = ""
	}
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("Trojan %s:%d", host, port)
	}
	return config.V2RayNode{
		Name:          name,
		Protocol:      "trojan",
		Address:       host,
		Port:          port,
		UUID:          pass,
		Network:       netType,
		HeaderType:    q.Get("headerType"),
		Host:          q.Get("host"),
		Path:          pathVal,
		TLS:           sec,
		SNI:           defaultStr(q.Get("sni"), q.Get("peer")),
		Fingerprint:   q.Get("fp"),
		ALPN:          q.Get("alpn"),
		AllowInsecure: q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true"),
		PublicKey:     q.Get("pbk"),
		ShortID:       q.Get("sid"),
	}, nil
}

func parseShadowsocks(uri string) (config.V2RayNode, error) {
	raw := strings.TrimPrefix(uri, "ss://")
	raw = strings.TrimPrefix(raw, "SS://")
	name := ""
	if hash := strings.Index(raw, "#"); hash >= 0 {
		name, _ = url.QueryUnescape(raw[hash+1:])
		raw = raw[:hash]
	}
	if qIdx := strings.Index(raw, "?"); qIdx >= 0 {
		raw = raw[:qIdx]
	}

	var method, password, host string
	var port int

	if at := strings.LastIndex(raw, "@"); at >= 0 {
		// SIP002: ss://base64(method:pass)@host:port or plain method:pass@host:port
		userPart := raw[:at]
		hostPort := raw[at+1:]
		if !strings.Contains(userPart, ":") {
			if dec, err := decodeFlexibleBase64(userPart); err == nil {
				userPart = string(dec)
			}
		}
		mp := strings.SplitN(userPart, ":", 2)
		if len(mp) != 2 {
			return config.V2RayNode{}, errors.New("ss 节点加密方式/密码格式无效")
		}
		method, password = mp[0], mp[1]
		h, pStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			return config.V2RayNode{}, fmt.Errorf("ss 地址格式无效: %w", err)
		}
		host = h
		port, _ = strconv.Atoi(pStr)
	} else {
		// Legacy: ss://base64(method:pass@host:port)
		dec, err := decodeFlexibleBase64(raw)
		if err != nil {
			return config.V2RayNode{}, fmt.Errorf("ss Base64 解码失败: %w", err)
		}
		s := string(dec)
		at := strings.LastIndex(s, "@")
		if at < 0 {
			return config.V2RayNode{}, errors.New("ss 节点格式无效")
		}
		mp := strings.SplitN(s[:at], ":", 2)
		if len(mp) != 2 {
			return config.V2RayNode{}, errors.New("ss 节点加密方式/密码无效")
		}
		method, password = mp[0], mp[1]
		h, pStr, err := net.SplitHostPort(s[at+1:])
		if err != nil {
			return config.V2RayNode{}, fmt.Errorf("ss 地址无效: %w", err)
		}
		host = h
		port, _ = strconv.Atoi(pStr)
	}

	if host == "" || port <= 0 || method == "" {
		return config.V2RayNode{}, errors.New("ss 节点信息不完整")
	}
	if name == "" {
		name = fmt.Sprintf("SS %s:%d", host, port)
	}
	return config.V2RayNode{
		Name:     name,
		Protocol: "shadowsocks",
		Address:  host,
		Port:     port,
		Security: method,
		UUID:     password,
		Network:  "tcp",
	}, nil
}

func containsAnyScheme(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "vmess://") ||
		strings.Contains(lower, "vless://") ||
		strings.Contains(lower, "trojan://") ||
		strings.Contains(lower, "ss://")
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func getStr(m map[string]interface{}, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case bool:
		return strconv.FormatBool(t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

func getInt(m map[string]interface{}, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}
