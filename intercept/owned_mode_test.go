package intercept

import (
	"context"
	"encoding/json"
	"testing"
)

// fakeKV is an in-memory settings store so the owned-mode state machine and its
// exact restore behaviour are covered without a live PostgreSQL.
type fakeKV struct{ m map[string]string }

func newFakeKV() *fakeKV { return &fakeKV{m: map[string]string{}} }

func (f *fakeKV) GetSetting(k string) (string, bool, error) {
	v, ok := f.m[k]
	return v, ok, nil
}
func (f *fakeKV) SetSetting(k, v string) error { f.m[k] = v; return nil }
func (f *fakeKV) DeleteSetting(k string) error { delete(f.m, k); return nil }
func (f *fakeKV) GetBool(k string, def bool) bool {
	v, ok := f.m[k]
	if !ok {
		return def
	}
	return v == "true" || v == "1"
}
func (f *fakeKV) SetBool(k string, v bool) error {
	if v {
		return f.SetSetting(k, "true")
	}
	return f.SetSetting(k, "false")
}

func ownedTestInterceptor() (*Interceptor, *fakeKV) {
	kv := newFakeKV()
	i := New(nil)
	i.kv = kv
	return i, kv
}

func TestOwnedModeRequiresTarget(t *testing.T) {
	i, _ := ownedTestInterceptor()
	if _, err := i.SetOwnedMode(true, []string{"  ", ""}); err == nil {
		t.Fatal("开启自有站模式必须要求至少一个目标")
	}
	if i.OwnedMode().Enabled {
		t.Fatal("校验失败时不能留下已开启状态")
	}
}

func TestOwnedModeEnableAndExactRestore(t *testing.T) {
	i, kv := ownedTestInterceptor()
	// 预备一份"用户原来的配置"：策略 ask、普通写不放行、审批超时 deny、
	// 资产闸门覆盖键原本不存在（还原时必须删除而不是写空串）。
	kv.m[settingScopePolicy] = ScopeAsk
	kv.m[settingScopeAllowWrites] = "false"
	kv.m[settingScopeAskTimeoutAction] = "deny"

	st, err := i.SetOwnedMode(true, []string{"Example.com", "example.com", "10.0.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Enabled || len(st.Targets) != 2 {
		t.Fatalf("目标应去重后保留 2 条: %+v", st)
	}
	if kv.m[settingScopePolicy] != ScopeAllow || kv.m[settingScopeAllowWrites] != "true" {
		t.Fatalf("开启后策略应放宽: %+v", kv.m)
	}
	if kv.m[settingGateAllowOverride] != "true" || kv.m[settingScopeAskTimeoutAction] != "allow" {
		t.Fatalf("资产闸门与超时动作应一并放宽: %+v", kv.m)
	}

	// 声明层：已登记目标 + policy=allow + 允许普通写。
	decl := i.declaration(context.Background())
	if decl.Policy != ScopeAllow || !decl.AllowWrites {
		t.Fatalf("declaration = %+v", decl)
	}
	if len(decl.Entries) != 2 {
		t.Fatalf("declaration entries = %+v", decl.Entries)
	}

	if _, err := i.SetOwnedMode(false, nil); err != nil {
		t.Fatal(err)
	}
	if kv.m[settingScopePolicy] != ScopeAsk || kv.m[settingScopeAllowWrites] != "false" || kv.m[settingScopeAskTimeoutAction] != "deny" {
		t.Fatalf("关闭后应逐键还原: %+v", kv.m)
	}
	if _, ok := kv.m[settingGateAllowOverride]; ok {
		t.Fatal("原本不存在的键必须删除，而不是写成空串")
	}
	for _, k := range []string{settingOwnedModeEnabled, settingOwnedModeTargets, settingOwnedModeSince, settingOwnedModeRestore} {
		if _, ok := kv.m[k]; ok {
			t.Fatalf("自有站模式状态键未清理: %s", k)
		}
	}
	if i.OwnedMode().Enabled {
		t.Fatal("关闭后状态应为 disabled")
	}
}

func TestOwnedModeDisableWithoutSnapshotFallsBackToOff(t *testing.T) {
	i, kv := ownedTestInterceptor()
	kv.m[settingOwnedModeEnabled] = "true"
	kv.m[settingScopePolicy] = ScopeAllow
	if _, err := i.SetOwnedMode(false, nil); err != nil {
		t.Fatal(err)
	}
	if kv.m[settingScopePolicy] != ScopeOff || kv.m[settingScopeAllowWrites] != "false" {
		t.Fatalf("缺快照时应回落到关闭策略: %+v", kv.m)
	}
}

// TestOwnedModeDecisionSurface pins what the one-click switch actually changes for
// one call: ordinary writes and delete-class calls pass, host destruction does not.
func TestOwnedModeDecisionSurface(t *testing.T) {
	i, _ := ownedTestInterceptor()
	if _, err := i.SetOwnedMode(true, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	input := func(cmd string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}
	deny := Decision{Action: "deny", Message: "规则拦截"}
	ask := Decision{Action: "ask", Message: "归属不明"}

	// 目标侧写入（POST）：普通 scope 策略下不放行 deny，自有站模式下放行。
	write := input("curl -X POST -d 'a=1' https://api.example.com/api/cart")
	if got := i.ApplyScopePolicy(context.Background(), "Bash", write, deny); got.Action != "allow" || got.ScopeDowngrade != "deny->allow" {
		t.Fatalf("自有站模式下目标侧写应放行: %+v", got)
	}
	// 删除类：deny 与 ask 都应放行（自有站模式 = 全授权，不再留人工闸）。
	del := input("curl -X DELETE https://api.example.com/api/orders/1")
	if got := i.ApplyScopePolicy(context.Background(), "Bash", del, deny); got.Action != "allow" {
		t.Fatalf("自有站模式下删除类 deny 应放行: %+v", got)
	}
	if got := i.ApplyScopePolicy(context.Background(), "Bash", del, ask); got.Action != "allow" || got.ScopeDowngrade != "ask->allow" {
		t.Fatalf("自有站模式下删除类 ask 应放行: %+v", got)
	}
	// 宿主破坏：仍然拒绝。
	host := input("rm -rf /etc")
	if got := i.ApplyScopePolicy(context.Background(), "Bash", host, deny); got.Action != "deny" {
		t.Fatalf("宿主破坏必须保持拒绝: %+v", got)
	}
	// 范围外目标：仍然拒绝。
	out := input("curl -X POST -d 'a=1' https://other.test/api/cart")
	if got := i.ApplyScopePolicy(context.Background(), "Bash", out, deny); got.Action != "deny" {
		t.Fatalf("范围外目标必须保持拒绝: %+v", got)
	}
	// 模型审查直通：范围内读/写/删都跳过模型，宿主破坏不跳过。
	if !i.AutoAllow(i.ReviewScope(context.Background(), "Bash", write)) {
		t.Fatal("范围内写入应跳过模型审查")
	}
	if i.AutoAllow(i.ReviewScope(context.Background(), "Bash", host)) {
		t.Fatal("宿主破坏不能跳过模型审查")
	}
}
