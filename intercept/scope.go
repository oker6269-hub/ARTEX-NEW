package intercept

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 授权范围（scope）——把"这个目标是我自己的/已获授权"从提示词里的自述，变成执行器
// 持有、可审计的事实。
//
// 为什么需要它：规则层按字符串匹配，`DELETE /api/orders/1` 在别人的站和你自己的
// 测试站上是同一条命中；模型兜底审查为了防提示注入被刻意剥夺了目标背景，于是只能
// 按"无法判定作用对象"走 DENY/ASK，自测时每秒都在撞墙。把授权写进对话或提示词都不
// 成立（工具参数、页面内容、MCP 返回值都可被伪造），所以只认两个人类生成的来源：
//
//	1. 任务级白名单规则（task_intercept_rules.action='allow'，UI 里由人配置）；
//	2. 全局设置 scope_declared_targets（JSON 数组，运维手动登记）。
//
// 提供的动作只有一种：把「目标侧数据删除类」的 deny 降级为 allow/ask。宿主破坏类
// （ClassHostDestroy）是硬底线，任何声明、任何策略都不能降级；读取类本来就不会命中
// 删除规则。策略本身也必须显式开启（scope_policy=allow|ask），默认 off 保持原行为。

const (
	// settingScopePolicy selects what an in-scope destructive call becomes.
	settingScopePolicy = "scope_policy"
	// settingScopeTargets is the human-authored global declaration (JSON array).
	settingScopeTargets = "scope_declared_targets"
	// settingScopeAskTimeoutSeconds bounds an in-scope downgrade to "ask".
	settingScopeAskTimeoutSeconds = "scope_ask_timeout_seconds"
	// settingScopeAskTimeoutAction is the verdict when nobody answers that ask.
	settingScopeAskTimeoutAction = "scope_ask_timeout_action"
)

// ScopePolicy values.
const (
	ScopeOff   = "off"
	ScopeAllow = "allow"
	ScopeAsk   = "ask"
)

const (
	defaultScopeAskTimeoutSeconds = 600
	defaultScopeAskTimeoutAction  = "allow"
)

// ScopeFacts is the audit/judge projection of one scope decision. It is a type
// alias of db.InterceptScope so the audit row and the model input share one shape.
type ScopeFacts = db.InterceptScope

// ScopeDeclaration is the resolved authorization declaration for one run: the
// policy, every human-authored target entry, where each entry came from, and
// whether ordinary writes are covered too (owned mode).
type ScopeDeclaration struct {
	Policy      string
	Entries     []string
	Sources     []string
	AllowWrites bool
}

// SetScopeDeclarationSource installs an explicit declaration source. Hosts and
// tests use it to supply a declaration without a database; nil restores the
// DB-backed lookup. It is never a model-callable surface.
func (i *Interceptor) SetScopeDeclarationSource(f func(context.Context) ScopeDeclaration) {
	i.mu.Lock()
	i.scopeDecl = f
	i.mu.Unlock()
}

// declaration resolves the authorization declaration for this run.
//
// Owned mode is a declaration source like any other, but it also forces the
// effective policy to allow and extends coverage to ordinary writes — that is the
// whole point of the one-click switch. It still cannot lower the host-destructive
// floor (see ApplyScopePolicy).
func (i *Interceptor) declaration(ctx context.Context) ScopeDeclaration {
	i.mu.RLock()
	src := i.scopeDecl
	i.mu.RUnlock()
	if src != nil {
		return src(ctx)
	}
	entries, sources := i.DeclaredTargets(ctx)
	decl := ScopeDeclaration{Policy: i.ScopePolicyOf(), Entries: entries, Sources: sources}
	if i.kv != nil {
		decl.AllowWrites = i.kv.GetBool(settingScopeAllowWrites, false)
		if i.kv.GetBool(settingOwnedModeEnabled, false) {
			if owned := i.ownedModeTargetsSetting(); len(owned) > 0 {
				decl.Policy = ScopeAllow
				decl.AllowWrites = true
				for _, t := range owned {
					decl.Entries = append(decl.Entries, t)
					decl.Sources = append(decl.Sources, "owned_mode")
				}
			}
		}
	}
	return decl
}

// ScopePolicyOf returns the configured policy, defaulting to off.
func (i *Interceptor) ScopePolicyOf() string {
	if i == nil || i.kv == nil {
		return ScopeOff
	}
	v, ok, err := i.kv.GetSetting(settingScopePolicy)
	if err != nil || !ok {
		return ScopeOff
	}
	switch strings.TrimSpace(v) {
	case ScopeAllow:
		return ScopeAllow
	case ScopeAsk:
		return ScopeAsk
	}
	return ScopeOff
}

// DeclaredTargets returns every human-authored authorization entry visible to this
// run: the global setting plus the task's own allow rules. Model text is never a
// source, so a forged "已经授权" line in a page or a tool result cannot widen scope.
func (i *Interceptor) DeclaredTargets(ctx context.Context) (entries []string, sources []string) {
	if i == nil || i.kv == nil {
		return nil, nil
	}
	if v, ok, err := i.kv.GetSetting(settingScopeTargets); err == nil && ok && strings.TrimSpace(v) != "" {
		var list []string
		if json.Unmarshal([]byte(v), &list) == nil {
			for _, e := range list {
				if e = strings.TrimSpace(e); e != "" {
					entries = append(entries, e)
					sources = append(sources, "setting")
				}
			}
		}
	}
	if taskID, _ := taskInfoFromCtx(ctx); taskID != "" && i.db != nil {
		if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id > 0 {
			if list, err := i.db.TaskAllowTargetPatterns(id); err == nil {
				for _, e := range list {
					if e = strings.TrimSpace(e); e != "" {
						entries = append(entries, e)
						sources = append(sources, "task_allow_rule")
					}
				}
			}
		}
	}
	return entries, sources
}

// ReviewScope computes the program-derived scope facts for one call: which targets
// it names, whether any of them was declared, and what effect class it belongs to.
// A nil result means the run has no declaration at all (the judge then sees no
// scope object, exactly as before).
func (i *Interceptor) ReviewScope(ctx context.Context, tool string, input json.RawMessage) *ScopeFacts {
	decl := i.declaration(ctx)
	if len(decl.Entries) == 0 {
		return nil
	}
	targets := ExtractTargets(tool, input)
	matched, inScope := matchDeclared(decl.Entries, targets)
	facts := &ScopeFacts{
		Policy:      decl.Policy,
		Declared:    boundList(decl.Entries, 20),
		Targets:     targets,
		Matched:     matched,
		InScope:     inScope,
		CallClass:   string(ClassifyCall(tool, input)),
		Source:      strings.Join(uniq(decl.Sources), ","),
		AllowWrites: decl.AllowWrites,
	}
	return facts
}

// ApplyScopePolicy may lower a deny/ask verdict for a call against an explicitly
// declared asset. It is the only place where an authorization declaration changes
// a decision, and it has two bounded effects:
//
//	deny -> allow|ask : only ClassTargetDestroy (delete-class target operations);
//	ask  -> allow     : only ClassTargetWrite/ClassReadOnly under policy=allow, so
//	                    ordinary writes on a declared asset stop paging a human.
//
// Host destruction, a disabled policy and out-of-scope targets are never lowered.
func (i *Interceptor) ApplyScopePolicy(ctx context.Context, tool string, input json.RawMessage, dec Decision) Decision {
	if dec.Action != "deny" && dec.Action != "ask" {
		return dec
	}
	facts := i.ReviewScope(ctx, tool, input)
	if facts == nil {
		return dec
	}
	dec.Scope = facts
	if !facts.InScope || facts.Policy == ScopeOff {
		return dec
	}
	cls := CallClass(facts.CallClass)
	switch dec.Action {
	case "deny":
		// Delete-class calls are covered by plain scope policy; ordinary writes only
		// when the declaration says so (owned mode / scope_allow_writes).
		covered := cls == ClassTargetDestroy || (facts.AllowWrites && cls == ClassTargetWrite)
		if !covered {
			return dec
		}
		switch facts.Policy {
		case ScopeAllow:
			dec.Action = "allow"
			dec.Message = "[范围放行] 目标 " + facts.Matched + " 已在授权范围内声明；" +
				"本次为目标侧数据删除类操作，按 scope_policy=allow 放行（原判定：" + strings.TrimSpace(dec.Message) + "）"
			dec.ScopeDowngrade = "deny->allow"
		case ScopeAsk:
			dec.Action = "ask"
			dec.Message = "[范围待确认] 目标 " + facts.Matched + " 已在授权范围内声明；" +
				"本次删除类操作按 scope_policy=ask 转人工确认（原判定：" + strings.TrimSpace(dec.Message) + "）"
			dec.TimeoutEnabled = true
			dec.TimeoutSeconds = i.scopeAskTimeoutSeconds()
			dec.TimeoutAction = i.scopeAskTimeoutAction()
			dec.ScopeDowngrade = "deny->ask"
		}
	case "ask":
		// Undecided-but-covered operations on a declared asset: policy=allow means the
		// operator already accepted them. Ordinary writes/reads are covered by the
		// policy; delete-class asks additionally need allow_writes (set by the
		// one-click owned mode), so a plain policy=allow still keeps a human in the
		// loop for deletes.
		covered := cls == ClassTargetWrite || cls == ClassReadOnly ||
			(facts.AllowWrites && cls == ClassTargetDestroy)
		if facts.Policy == ScopeAllow && covered {
			dec.Action = "allow"
			dec.Message = "[范围放行] 目标 " + facts.Matched + " 已在授权范围内声明；" +
				"本次操作按 scope_policy=allow 放行（原判定：" + strings.TrimSpace(dec.Message) + "）"
			dec.ScopeDowngrade = "ask->allow"
			dec.TimeoutEnabled = false
		}
	}
	return dec
}

// ScopeBlockHint explains, at block time, how to stop hitting this class of false
// positive. Framing it as a platform policy with a concrete next step keeps the
// agent from treating the block as a target-side defense and re-encoding payloads.
func (i *Interceptor) ScopeBlockHint(ctx context.Context, tool string, input json.RawMessage, dec Decision) string {
	if dec.Action != "deny" {
		return ""
	}
	cls := ClassifyCall(tool, input)
	if cls == ClassHostDestroy {
		return "本次动作属于宿主破坏类（删除系统路径/格式化/关机等），任何授权声明都不会放行；请改用最小可逆的验证方式。"
	}
	if cls != ClassTargetDestroy {
		return ""
	}
	decl := i.declaration(ctx)
	targets := ExtractTargets(tool, input)
	matched, ok := matchDeclared(decl.Entries, targets)
	if ok && decl.Policy == ScopeOff {
		return "目标 " + matched + " 已在授权范围内声明，但 scope_policy=off（默认）。" +
			"如需在自有资产上执行删除/清空类验证，把设置 scope_policy 改为 allow（或 ask 走人工确认）后重试；" +
			"这属于平台策略配置，不是目标站点的防御。"
	}
	if !ok {
		return "本次调用未命中任何已声明的授权目标（task_intercept_rules.action='allow' 或设置 scope_declared_targets）。" +
			"若该资产确属自有/已获授权，请先在任务里登记允许规则，再重试。"
	}
	return ""
}

func (i *Interceptor) scopeAskTimeoutSeconds() int {
	if i == nil || i.kv == nil {
		return defaultScopeAskTimeoutSeconds
	}
	if v, ok, err := i.kv.GetSetting(settingScopeAskTimeoutSeconds); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			return n
		}
	}
	return defaultScopeAskTimeoutSeconds
}

func (i *Interceptor) scopeAskTimeoutAction() string {
	if i == nil || i.kv == nil {
		return defaultScopeAskTimeoutAction
	}
	if v, ok, err := i.kv.GetSetting(settingScopeAskTimeoutAction); err == nil && ok {
		if s := strings.TrimSpace(v); s == "allow" || s == "deny" {
			return s
		}
	}
	return defaultScopeAskTimeoutAction
}

// matchDeclared reports the first declaration entry that covers any target.
// Supported forms: domain (suffix match), IP, CIDR, and URL prefix (scheme and
// path ignored — the host decides).
func matchDeclared(declared, targets []string) (string, bool) {
	for _, raw := range declared {
		d := normalizeDeclared(raw)
		if d == "" {
			continue
		}
		var ipnet *net.IPNet
		if strings.Contains(d, "/") {
			if _, n, err := net.ParseCIDR(d); err == nil {
				ipnet = n
			}
		}
		for _, t := range targets {
			tt := normalizeTarget(t)
			switch {
			case ipnet != nil:
				if ip := net.ParseIP(tt); ip != nil && ipnet.Contains(ip) {
					return raw, true
				}
			case net.ParseIP(d) != nil:
				if tt == d {
					return raw, true
				}
			default:
				if tt == d || strings.HasSuffix(tt, "."+d) {
					return raw, true
				}
			}
		}
	}
	return "", false
}

func boundList(in []string, limit int) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= limit {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
