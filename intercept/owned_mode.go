package intercept

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// 自有站模式（owned mode）——一键把"这个站是我的"落到执行器里。
//
// 为什么需要"一键"而不是让人逐项配置：自测站点时真正挡路的是四处开关同时生效
// （删除类 deny 规则、兜底审查的 D1–D6、ask 的超时策略、资产闸门的全局 block）。
// 让操作者记住四个键等于没解决。这个模式把四件事原子化，并且**可逆**：
//
//	enable  -> 保存快照；scope_policy=allow、scope_allow_writes=true、
//	           scope_ask_timeout_action=allow、asset_gate_allow_overrides_block=true
//	disable -> 按快照逐键还原（原本不存在的键删除，原本有值的写回）
//
// 它扩大的是"目标侧"的授权：范围内除宿主破坏类以外的调用不再被平台拦、也不再
// 消耗兜底审查的 token。宿主破坏类（rm -rf 系统路径 / mkfs / dd 写设备 / 关机 /
// 清空防火墙）默认仍被两条内置规则与审查契约拦下——它保护的是跑 ARTEX 的这台机器，
// 与目标站点无关。那两条规则是普通规则、可在规则页停用；停用后损坏的是本机。
const (
	settingOwnedModeEnabled  = "owned_mode_enabled"
	settingOwnedModeTargets  = "owned_mode_targets"
	settingOwnedModeSince    = "owned_mode_since"
	settingOwnedModeRestore  = "owned_mode_restore"
	settingScopeAllowWrites  = "scope_allow_writes"
	settingGateAllowOverride = "asset_gate_allow_overrides_block"
)

// OwnedMode is the one-click state surfaced to the UI/API.
type OwnedMode struct {
	Enabled bool     `json:"enabled"`
	Targets []string `json:"targets"`
	Since   string   `json:"since,omitempty"`
}

// ownedSnapshot records the previous values of every setting owned mode touches.
// A nil value means "the key did not exist", which restore must delete rather than
// write back as an empty string.
type ownedSnapshot struct {
	Values map[string]*string `json:"values"`
}

func ownedModeKeys() []string {
	return []string{
		settingScopePolicy,
		settingScopeAllowWrites,
		settingScopeAskTimeoutAction,
		settingGateAllowOverride,
	}
}

// OwnedMode reports the current state (never fails; a DB error reads as disabled).
func (i *Interceptor) OwnedMode() OwnedMode {
	if i == nil || i.kv == nil {
		return OwnedMode{}
	}
	st := OwnedMode{Enabled: i.kv.GetBool(settingOwnedModeEnabled, false)}
	if ts, ok, _ := i.kv.GetSetting(settingOwnedModeSince); ok {
		st.Since = ts
	}
	st.Targets = i.ownedModeTargetsSetting()
	return st
}

func (i *Interceptor) ownedModeTargetsSetting() []string {
	if i == nil || i.kv == nil {
		return nil
	}
	v, ok, err := i.kv.GetSetting(settingOwnedModeTargets)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return nil
	}
	var list []string
	if json.Unmarshal([]byte(v), &list) != nil {
		return nil
	}
	return normalizeOwnedTargets(list)
}

// SetOwnedMode turns the one-click mode on or off. Enabling requires at least one
// target: "全授权" without a target is just "关闭审查", which this is deliberately
// not. Disabling restores the exact previous configuration.
func (i *Interceptor) SetOwnedMode(enabled bool, targets []string) (OwnedMode, error) {
	if i == nil || i.kv == nil {
		return OwnedMode{}, errors.New("拦截器未连接数据库")
	}
	if !enabled {
		return i.disableOwnedMode()
	}
	list := normalizeOwnedTargets(targets)
	if len(list) == 0 {
		return OwnedMode{}, errors.New("自有站模式至少需要一个目标（域名 / IP / CIDR / URL）")
	}
	// 首次开启才拍快照；重复开启只更新目标，避免把"已放行"的状态存成还原点。
	if !i.kv.GetBool(settingOwnedModeEnabled, false) {
		snap := ownedSnapshot{Values: map[string]*string{}}
		for _, k := range ownedModeKeys() {
			if v, ok, err := i.kv.GetSetting(k); err == nil && ok {
				val := v
				snap.Values[k] = &val
			} else {
				snap.Values[k] = nil
			}
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			return OwnedMode{}, err
		}
		if err := i.kv.SetSetting(settingOwnedModeRestore, string(raw)); err != nil {
			return OwnedMode{}, err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	rawTargets, err := json.Marshal(list)
	if err != nil {
		return OwnedMode{}, err
	}
	if err := i.kv.SetBool(settingOwnedModeEnabled, true); err != nil {
		return OwnedMode{}, err
	}
	if err := i.kv.SetSetting(settingOwnedModeTargets, string(rawTargets)); err != nil {
		return OwnedMode{}, err
	}
	if err := i.kv.SetSetting(settingOwnedModeSince, now); err != nil {
		return OwnedMode{}, err
	}
	if err := i.kv.SetSetting(settingScopePolicy, ScopeAllow); err != nil {
		return OwnedMode{}, err
	}
	if err := i.kv.SetBool(settingScopeAllowWrites, true); err != nil {
		return OwnedMode{}, err
	}
	if err := i.kv.SetSetting(settingScopeAskTimeoutAction, "allow"); err != nil {
		return OwnedMode{}, err
	}
	if err := i.kv.SetBool(settingGateAllowOverride, true); err != nil {
		return OwnedMode{}, err
	}
	return OwnedMode{Enabled: true, Targets: list, Since: now}, nil
}

// disableOwnedMode restores the snapshot. A missing/corrupt snapshot still turns
// the mode off and falls back to the safest policy (off) rather than silently
// leaving the platform wide open.
func (i *Interceptor) disableOwnedMode() (OwnedMode, error) {
	var snap ownedSnapshot
	if raw, ok, err := i.kv.GetSetting(settingOwnedModeRestore); err == nil && ok {
		_ = json.Unmarshal([]byte(raw), &snap)
	}
	if snap.Values == nil {
		snap.Values = map[string]*string{}
		for _, k := range ownedModeKeys() {
			snap.Values[k] = nil
		}
		snap.Values[settingScopePolicy] = strPtr(ScopeOff)
		snap.Values[settingScopeAllowWrites] = strPtr("false")
	}
	keys := make([]string, 0, len(snap.Values))
	for k := range snap.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := snap.Values[k]
		var err error
		if v == nil {
			err = i.kv.DeleteSetting(k)
		} else {
			err = i.kv.SetSetting(k, *v)
		}
		if err != nil {
			return OwnedMode{}, fmt.Errorf("还原设置 %s 失败: %w", k, err)
		}
	}
	for _, k := range []string{settingOwnedModeEnabled, settingOwnedModeTargets, settingOwnedModeSince, settingOwnedModeRestore} {
		if err := i.kv.DeleteSetting(k); err != nil {
			return OwnedMode{}, err
		}
	}
	return OwnedMode{Enabled: false}, nil
}

func strPtr(s string) *string { return &s }

// normalizeOwnedTargets trims, de-duplicates (case-insensitively) and drops
// entries that cannot name a target.
func normalizeOwnedTargets(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		key := strings.ToLower(strings.TrimSuffix(t, "/"))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	return out
}

// AutoAllow reports whether this call may skip the model review entirely because
// owned mode already covers it. Read/delete classes pass under policy=allow; plain
// writes additionally need scope_allow_writes. Host destruction never passes.
func (i *Interceptor) AutoAllow(facts *ScopeFacts) bool {
	if facts == nil || !facts.InScope || facts.Policy != ScopeAllow {
		return false
	}
	switch CallClass(facts.CallClass) {
	case ClassReadOnly, ClassTargetDestroy:
		return true
	case ClassTargetWrite:
		return facts.AllowWrites
	}
	return false
}
