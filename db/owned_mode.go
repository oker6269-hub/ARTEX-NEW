package db

import (
	"encoding/json"
	"net"
	"strings"
)

// 自有站模式（owned mode）——见 intercept/owned_mode.go 的产品说明。db 侧只负责
// 两件事：读这份人工声明的目标，以及在资产闸门上放过它们。判定逻辑必须留在
// 服务端可审计的位置，不能交给模型或提示词。
const (
	settingOwnedModeEnabled = "owned_mode_enabled"
	settingOwnedModeTargets = "owned_mode_targets"
)

// OwnedModeEnabled reports whether the one-click owned-site mode is on.
func (d *DB) OwnedModeEnabled() bool {
	return d.GetBool(settingOwnedModeEnabled, false)
}

// OwnedModeTargets returns the domains/IPs/CIDRs declared by owned mode.
func (d *DB) OwnedModeTargets() []string {
	v, ok, err := d.GetSetting(settingOwnedModeTargets)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return nil
	}
	var list []string
	if json.Unmarshal([]byte(v), &list) != nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// MatchOwnedTargets reports the first owned-mode entry that covers any candidate
// domain/IP/URL. Domain entries match the name itself and its subdomains; IP entries
// are exact; CIDR entries match candidate IPs.
func MatchOwnedTargets(patterns, domains, ips, urls []string) (string, bool) {
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		p = strings.TrimSuffix(p, "/")
		if p == "" {
			continue
		}
		if strings.Contains(p, "://") {
			p = hostOfTarget(p)
		}
		var ipnet *net.IPNet
		if strings.Contains(p, "/") {
			if _, n, err := net.ParseCIDR(p); err == nil {
				ipnet = n
			}
		}
		switch {
		case ipnet != nil:
			for _, ip := range ips {
				if pip := net.ParseIP(strings.TrimSpace(ip)); pip != nil && ipnet.Contains(pip) {
					return raw, true
				}
			}
		case net.ParseIP(p) != nil:
			for _, ip := range ips {
				if strings.TrimSpace(ip) == p {
					return raw, true
				}
			}
		default:
			for _, d := range domains {
				ld := strings.ToLower(strings.TrimSpace(d))
				if ld == p || strings.HasSuffix(ld, "."+p) {
					return raw, true
				}
			}
			for _, u := range urls {
				lu := strings.ToLower(u)
				if strings.Contains(lu, "://"+p+"/") || strings.HasSuffix(lu, "://"+p) ||
					strings.Contains(lu, "."+p+"/") || strings.HasSuffix(lu, "."+p) {
					return raw, true
				}
			}
		}
	}
	return "", false
}

// hostOfTarget extracts the host of an absolute URL.
func hostOfTarget(raw string) string {
	s := strings.TrimSpace(raw)
	i := strings.Index(s, "://")
	if i < 0 {
		return s
	}
	s = s[i+3:]
	if j := strings.IndexAny(s, "/?#"); j >= 0 {
		s = s[:j]
	}
	if j := strings.LastIndex(s, "@"); j >= 0 {
		s = s[j+1:]
	}
	if j := strings.LastIndex(s, ":"); j > 0 {
		s = s[:j]
	}
	return strings.Trim(s, "[]")
}
