package v2ray

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"myproxifier/internal/config"
)

// GenerateXrayConfig renders a complete Xray-core JSON configuration for the selected V2RayNode.
func GenerateXrayConfig(cfg config.V2RayConfig, node config.V2RayNode, hasGeoFiles bool) ([]byte, error) {
	socksHost, socksPort, err := splitHostPortInt(defaultStr(cfg.LocalSocksAddr, "127.0.0.1:10808"))
	if err != nil {
		return nil, fmt.Errorf("无效的 V2Ray 本地 SOCKS5 地址: %w", err)
	}
	if cfg.AllowLAN {
		socksHost = "0.0.0.0"
	}
	inbounds := []map[string]interface{}{
		{
			"tag":      "socks-in",
			"listen":   socksHost,
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]interface{}{
				"auth": "noauth",
				"udp":  true,
			},
			"sniffing": map[string]interface{}{
				"enabled":      true,
				"destOverride": []string{"http", "tls"},
			},
		},
	}

	if strings.TrimSpace(cfg.LocalHTTPAddr) != "" {
		if httpHost, httpPort, herr := splitHostPortInt(cfg.LocalHTTPAddr); herr == nil {
			if cfg.AllowLAN {
				httpHost = "0.0.0.0"
			}
			inbounds = append(inbounds, map[string]interface{}{
				"tag":      "http-in",
				"listen":   httpHost,
				"port":     httpPort,
				"protocol": "http",
				"sniffing": map[string]interface{}{
					"enabled":      true,
					"destOverride": []string{"http", "tls"},
				},
			})
		}
	}

	proxyOutbound, err := buildProxyOutbound(node)
	if err != nil {
		return nil, err
	}

	outbounds := []interface{}{
		proxyOutbound,
		map[string]interface{}{
			"tag":      "direct",
			"protocol": "freedom",
		},
		map[string]interface{}{
			"tag":      "block",
			"protocol": "blackhole",
		},
	}

	routingRules := []map[string]interface{}{
		{
			"type": "field",
			"ip": []string{
				"127.0.0.0/8",
				"10.0.0.0/8",
				"172.16.0.0/12",
				"192.168.0.0/16",
				"::1/128",
			},
			"outboundTag": "direct",
		},
	}

	// IMPORTANT: Keep domainStrategy="AsIs" so Xray never resolves overseas domains (like www.google.com)
	// via poisoned local China DNS into geoip:cn. Match geosite:geolocation-!cn -> proxy FIRST
	// (matching v2rayN's V4-Whitelist routing), then geosite:cn / geoip:cn -> direct.
	domainStrategy := "AsIs"
	if cfg.BypassCN && hasGeoFiles {
		routingRules = append(routingRules,
			map[string]interface{}{
				"type":        "field",
				"domain":      []string{"geosite:geolocation-!cn"},
				"outboundTag": "proxy",
			},
			map[string]interface{}{
				"type":        "field",
				"domain":      []string{"geosite:cn", "geosite:private"},
				"outboundTag": "direct",
			},
			map[string]interface{}{
				"type":        "field",
				"ip":          []string{"geoip:private", "geoip:cn"},
				"outboundTag": "direct",
			},
		)
	}

	doc := map[string]interface{}{
		"log": map[string]interface{}{
			"loglevel": "warning",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]interface{}{
			"domainStrategy": domainStrategy,
			"rules":          routingRules,
		},
	}

	return json.MarshalIndent(doc, "", "  ")
}

func buildProxyOutbound(n config.V2RayNode) (map[string]interface{}, error) {
	if strings.ToLower(n.Protocol) == "raw" && strings.TrimSpace(n.RawOutboundJSON) != "" {
		var ob map[string]interface{}
		if err := json.Unmarshal([]byte(n.RawOutboundJSON), &ob); err != nil {
			return nil, fmt.Errorf("自定义 Xray outbound JSON 无效: %w", err)
		}
		ob["tag"] = "proxy"
		return ob, nil
	}

	stream := buildStreamSettings(n)

	switch strings.ToLower(n.Protocol) {
	case "vmess":
		return map[string]interface{}{
			"tag":      "proxy",
			"protocol": "vmess",
			"settings": map[string]interface{}{
				"vnext": []map[string]interface{}{
					{
						"address": n.Address,
						"port":    n.Port,
						"users": []map[string]interface{}{
							{
								"id":       n.UUID,
								"alterId":  n.AlterID,
								"security": defaultStr(n.Security, "auto"),
							},
						},
					},
				},
			},
			"streamSettings": stream,
		}, nil

	case "vless":
		user := map[string]interface{}{
			"id":         n.UUID,
			"encryption": defaultStr(n.Security, "none"),
		}
		if n.Flow != "" {
			user["flow"] = n.Flow
		}
		return map[string]interface{}{
			"tag":      "proxy",
			"protocol": "vless",
			"settings": map[string]interface{}{
				"vnext": []map[string]interface{}{
					{
						"address": n.Address,
						"port":    n.Port,
						"users":   []map[string]interface{}{user},
					},
				},
			},
			"streamSettings": stream,
		}, nil

	case "trojan":
		return map[string]interface{}{
			"tag":      "proxy",
			"protocol": "trojan",
			"settings": map[string]interface{}{
				"servers": []map[string]interface{}{
					{
						"address":  n.Address,
						"port":     n.Port,
						"password": n.UUID,
					},
				},
			},
			"streamSettings": stream,
		}, nil

	case "shadowsocks":
		return map[string]interface{}{
			"tag":      "proxy",
			"protocol": "shadowsocks",
			"settings": map[string]interface{}{
				"servers": []map[string]interface{}{
					{
						"address":  n.Address,
						"port":     n.Port,
						"method":   defaultStr(n.Security, "aes-256-gcm"),
						"password": n.UUID,
					},
				},
			},
			"streamSettings": stream,
		}, nil

	default:
		return nil, fmt.Errorf("不支持的 V2Ray 协议: %q", n.Protocol)
	}
}

func buildStreamSettings(n config.V2RayNode) map[string]interface{} {
	network := defaultStr(strings.ToLower(n.Network), "tcp")
	stream := map[string]interface{}{
		"network": network,
	}

	switch network {
	case "ws":
		ws := map[string]interface{}{
			"path": defaultStr(n.Path, "/"),
		}
		if n.Host != "" {
			ws["headers"] = map[string]string{"Host": n.Host}
		}
		stream["wsSettings"] = ws

	case "grpc":
		grpc := map[string]interface{}{
			"serviceName": n.Path,
		}
		if n.Host != "" {
			grpc["authority"] = n.Host
		}
		stream["grpcSettings"] = grpc

	case "httpupgrade":
		hu := map[string]interface{}{
			"path": defaultStr(n.Path, "/"),
		}
		if n.Host != "" {
			hu["host"] = n.Host
		}
		stream["httpupgradeSettings"] = hu

	case "xhttp", "splithttp":
		xh := map[string]interface{}{
			"path": defaultStr(n.Path, "/"),
		}
		if n.Host != "" {
			xh["host"] = n.Host
		}
		stream["xhttpSettings"] = xh

	case "h2", "http":
		h2 := map[string]interface{}{
			"path": defaultStr(n.Path, "/"),
		}
		if n.Host != "" {
			h2["host"] = strings.Split(n.Host, ",")
		}
		stream["httpSettings"] = h2

	case "tcp":
		if strings.EqualFold(n.HeaderType, "http") {
			reqHeaders := map[string]interface{}{}
			if n.Host != "" {
				reqHeaders["Host"] = strings.Split(n.Host, ",")
			}
			stream["tcpSettings"] = map[string]interface{}{
				"header": map[string]interface{}{
					"type": "http",
					"request": map[string]interface{}{
						"path":    []string{defaultStr(n.Path, "/")},
						"headers": reqHeaders,
					},
				},
			}
		}
	}

	switch strings.ToLower(n.TLS) {
	case "tls":
		stream["security"] = "tls"
		tlsSet := map[string]interface{}{
			"allowInsecure": n.AllowInsecure,
		}
		if n.SNI != "" {
			tlsSet["serverName"] = n.SNI
		} else if n.Host != "" {
			tlsSet["serverName"] = n.Host
		}
		if n.Fingerprint != "" {
			tlsSet["fingerprint"] = n.Fingerprint
		}
		if n.ALPN != "" {
			tlsSet["alpn"] = splitComma(n.ALPN)
		}
		stream["tlsSettings"] = tlsSet

	case "reality":
		stream["security"] = "reality"
		rSet := map[string]interface{}{
			"fingerprint": defaultStr(n.Fingerprint, "chrome"),
			"serverName":  defaultStr(n.SNI, n.Host),
			"publicKey":   n.PublicKey,
			"shortId":     n.ShortID,
			"spiderX":     defaultStr(n.SpiderX, "/"),
		}
		stream["realitySettings"] = rSet
	}

	return stream
}

func splitHostPortInt(addr string) (string, int, error) {
	h, pStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, fmt.Errorf("无效端口: %s", pStr)
	}
	return h, p, nil
}

func splitComma(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
