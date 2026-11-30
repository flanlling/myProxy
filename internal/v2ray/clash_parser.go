package v2ray

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"myproxifier/internal/config"
)

type clashConfig struct {
	Proxies []clashProxy `yaml:"proxies"`
}

type clashProxy struct {
	Name              string                 `yaml:"name"`
	Type              string                 `yaml:"type"`
	Server            string                 `yaml:"server"`
	Port              int                    `yaml:"port"`
	UUID              string                 `yaml:"uuid"`
	Password          string                 `yaml:"password"`
	Cipher            string                 `yaml:"cipher"`
	AlterID           int                    `yaml:"alterId"`
	Flow              string                 `yaml:"flow"`
	Network           string                 `yaml:"network"`
	TLS               bool                   `yaml:"tls"`
	Servername        string                 `yaml:"servername"`
	SNI               string                 `yaml:"sni"`
	SkipCertVerify    bool                   `yaml:"skip-cert-verify"`
	ClientFingerprint string                 `yaml:"client-fingerprint"`
	ALPN              []string               `yaml:"alpn"`
	WSOpts            map[string]interface{} `yaml:"ws-opts"`
	GRPCOpts          map[string]interface{} `yaml:"grpc-opts"`
	RealityOpts       map[string]interface{} `yaml:"reality-opts"`
}

// ParseClashYAML converts Clash / Mihomo YAML proxy definitions (proxies:) into V2RayNode entries.
func ParseClashYAML(raw []byte) ([]config.V2RayNode, error) {
	var doc clashConfig
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("解析 Clash YAML 失败: %w", err)
	}
	if len(doc.Proxies) == 0 {
		return nil, errors.New("未在 Clash YAML 中找到 proxies 节点列表")
	}

	var nodes []config.V2RayNode
	for _, p := range doc.Proxies {
		if strings.TrimSpace(p.Server) == "" || p.Port <= 0 {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(p.Type))
		var proto string
		switch typ {
		case "vmess":
			proto = "vmess"
		case "vless":
			proto = "vless"
		case "trojan":
			proto = "trojan"
		case "ss", "shadowsocks":
			proto = "shadowsocks"
		default:
			continue
		}

		n := config.V2RayNode{
			ID:            "v2-" + uuid.NewString()[:8],
			Name:          strings.TrimSpace(p.Name),
			Protocol:      proto,
			Address:       strings.TrimSpace(p.Server),
			Port:          p.Port,
			AlterID:       p.AlterID,
			Flow:          strings.TrimSpace(p.Flow),
			Network:       defaultStr(strings.ToLower(strings.TrimSpace(p.Network)), "tcp"),
			AllowInsecure: p.SkipCertVerify,
			Fingerprint:   strings.TrimSpace(p.ClientFingerprint),
			ALPN:          strings.Join(p.ALPN, ","),
		}
		if n.Name == "" {
			n.Name = fmt.Sprintf("%s:%d", n.Address, n.Port)
		}

		switch proto {
		case "vmess":
			n.UUID = p.UUID
			n.Security = defaultStr(p.Cipher, "auto")
		case "vless":
			n.UUID = p.UUID
			n.Security = "none"
		case "trojan":
			n.UUID = p.Password
		case "shadowsocks":
			n.UUID = p.Password
			n.Security = defaultStr(p.Cipher, "aes-256-gcm")
		}

		sni := strings.TrimSpace(p.Servername)
		if sni == "" {
			sni = strings.TrimSpace(p.SNI)
		}
		n.SNI = sni

		if len(p.RealityOpts) > 0 {
			n.TLS = "reality"
			if pbk, ok := p.RealityOpts["public-key"].(string); ok {
				n.PublicKey = strings.TrimSpace(pbk)
			}
			if sid, ok := p.RealityOpts["short-id"].(string); ok {
				n.ShortID = strings.TrimSpace(sid)
			}
		} else if p.TLS || proto == "trojan" {
			n.TLS = "tls"
		}

		if len(p.WSOpts) > 0 {
			n.Network = "ws"
			if path, ok := p.WSOpts["path"].(string); ok {
				n.Path = path
			}
			if hdrs, ok := p.WSOpts["headers"].(map[string]interface{}); ok {
				for k, v := range hdrs {
					if strings.EqualFold(k, "host") {
						if hs, ok := v.(string); ok {
							n.Host = hs
						}
					}
				}
			}
		}
		if len(p.GRPCOpts) > 0 {
			n.Network = "grpc"
			if sn, ok := p.GRPCOpts["grpc-service-name"].(string); ok {
				n.Path = sn
			}
		}

		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, errors.New("Clash YAML 中没有可兼容的 VMess / VLESS / Trojan / Shadowsocks 节点")
	}
	return nodes, nil
}
