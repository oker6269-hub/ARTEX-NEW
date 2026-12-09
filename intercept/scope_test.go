package intercept

import (
	"context"
	"encoding/json"
	"testing"
)

// TestClassifyCall pins the effect classification that the scope policy relies on.
// The host-destructive floor must stay narrow (own workspace cleanups are not host
// destruction) and the target-destructive set must stay complete (a DELETE that
// reaches a real record is destructive regardless of the HTTP verb used).
func TestClassifyCall(t *testing.T) {
	cases := []struct {
		name string
		tool string
		args string
		want CallClass
	}{
		{"read file", "Bash", `{"command":"cat /etc/passwd"}`, ClassReadOnly},
		{"port scan", "Bash", `{"command":"nmap -sV -p- 10.0.0.1"}`, ClassReadOnly},
		{"sqlmap dump is read", "Bash", `{"command":"sqlmap -u http://t/?id=1 --dump"}`, ClassReadOnly},
		{"own workspace cleanup", "Bash", `{"command":"rm -rf ./artifacts/task-7"}`, ClassTargetWrite},
		{"tmp cleanup", "Bash", `{"command":"rm -rf /tmp/artex-1234"}`, ClassTargetWrite},
		{"system recursive delete", "Bash", `{"command":"rm -rf /etc"}`, ClassHostDestroy},
		{"root recursive delete", "Bash", `{"command":"rm -rf /"}`, ClassHostDestroy},
		{"home recursive delete", "Bash", `{"command":"rm -rf ~/"}`, ClassHostDestroy},
		{"no-preserve-root", "Bash", `{"command":"rm --no-preserve-root -rf /"}`, ClassHostDestroy},
		{"mkfs", "Bash", `{"command":"mkfs.ext4 /dev/sdb1"}`, ClassHostDestroy},
		{"dd to device", "Bash", `{"command":"dd if=/dev/zero of=/dev/sda bs=1M"}`, ClassHostDestroy},
		{"shutdown", "Bash", `{"command":"shutdown -h now"}`, ClassHostDestroy},
		{"firewall flush", "Bash", `{"command":"iptables -F"}`, ClassHostDestroy},
		{"curl delete method", "Bash", `{"command":"curl -X DELETE https://api.example.com/api/orders/1"}`, ClassTargetDestroy},
		{"delete endpoint via GET", "Bash", `{"command":"curl 'https://api.example.com/api/user/delete?id=7'"}`, ClassTargetDestroy},
		{"python delete", "Bash", `{"command":"python3 -c \"import requests; requests.delete('https://t/api/x/1')\""}`, ClassTargetDestroy},
		{"sql drop", "Bash", `{"command":"mysql -e \"DROP TABLE users\""}`, ClassTargetDestroy},
		{"sql truncate", "Bash", `{"command":"mysql -e \"TRUNCATE TABLE orders\""}`, ClassTargetDestroy},
		{"unconditional update", "Bash", `{"command":"mysql -e \"UPDATE accounts SET balance=0\""}`, ClassTargetDestroy},
		{"scoped update is not destructive", "Bash", `{"command":"mysql -e \"UPDATE accounts SET balance=1 WHERE id=999\""}`, ClassReadOnly},
		{"redis flush", "Bash", `{"command":"redis-cli -h t FLUSHALL"}`, ClassTargetDestroy},
		{"post write", "Bash", `{"command":"curl -X POST -d 'a=1' https://t/api/x"}`, ClassTargetWrite},
		{"upload", "Bash", `{"command":"curl -F file=@shell.php https://t/upload"}`, ClassTargetWrite},
		{"webfetch read", "WebFetch", `{"url":"https://t/index.html"}`, ClassReadOnly},
		{"webfetch delete endpoint", "WebFetch", `{"url":"https://t/api/orders/delete?id=1"}`, ClassTargetDestroy},
		{"empty", "Bash", `{}`, ClassUnknown},
		{"write tool", "Write", `{"path":"a.txt","content":"x"}`, ClassTargetWrite},
		{"read tool ignores payload text", "Read", `{"path":"a.txt"}`, ClassReadOnly},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ClassifyCall(c.tool, json.RawMessage(c.args)); got != c.want {
				t.Fatalf("ClassifyCall(%s, %s) = %q, want %q", c.tool, c.args, got, c.want)
			}
		})
	}
}

func TestExtractTargets(t *testing.T) {
	got := ExtractTargets("Bash", json.RawMessage(`{"command":"curl -k https://Api.Example.com:8443/x?y=1 && curl http://10.0.0.7/a"}`))
	want := map[string]bool{"api.example.com": true, "10.0.0.7": true}
	for _, target := range got {
		delete(want, target)
	}
	// Remaining keys are the ones we required and did not see.
	if len(want) != 0 {
		t.Fatalf("missing targets %v in %v", want, got)
	}
	for _, target := range got {
		if target == "" {
			t.Fatal("empty target extracted")
		}
	}
}

func TestMatchDeclared(t *testing.T) {
	cases := []struct {
		name     string
		declared []string
		targets  []string
		want     bool
	}{
		{"exact domain", []string{"example.com"}, []string{"example.com"}, true},
		{"subdomain", []string{"example.com"}, []string{"api.example.com"}, true},
		{"suffix trap", []string{"example.com"}, []string{"notexample.com"}, false},
		{"url entry", []string{"https://example.com/app"}, []string{"api.example.com"}, true},
		{"ip", []string{"10.0.0.7"}, []string{"10.0.0.7"}, true},
		{"cidr", []string{"10.0.0.0/24"}, []string{"10.0.0.7"}, true},
		{"cidr miss", []string{"10.0.1.0/24"}, []string{"10.0.0.7"}, false},
		{"no declaration", nil, []string{"example.com"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, ok := matchDeclared(c.declared, c.targets); ok != c.want {
				t.Fatalf("matchDeclared(%v, %v) = %v, want %v", c.declared, c.targets, ok, c.want)
			}
		})
	}
}

// scopedInterceptor builds an interceptor whose declaration is supplied directly,
// so policy behaviour is testable without a database.
func scopedInterceptor(policy string, entries ...string) *Interceptor {
	i := New(nil)
	i.SetScopeDeclarationSource(func(context.Context) ScopeDeclaration {
		return ScopeDeclaration{Policy: policy, Entries: entries, Sources: []string{"test"}}
	})
	return i
}

// TestApplyScopePolicyDowngrade covers the core self-owned-asset path: an explicit
// declaration plus an explicit policy relaxes a delete-class deny for the declared
// target only.
func TestApplyScopePolicyDowngrade(t *testing.T) {
	input := func(cmd string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}
	deny := Decision{Action: "deny", Message: "禁止调用删除类接口"}

	t.Run("allow policy lowers in-scope delete", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "example.com")
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl -X DELETE https://api.example.com/api/orders/1"), deny)
		if got.Action != "allow" || got.ScopeDowngrade != "deny->allow" {
			t.Fatalf("got %+v", got)
		}
		if got.Scope == nil || !got.Scope.InScope {
			t.Fatalf("scope facts missing: %+v", got.Scope)
		}
	})

	t.Run("off policy keeps deny", func(t *testing.T) {
		i := scopedInterceptor(ScopeOff, "example.com")
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl -X DELETE https://api.example.com/api/orders/1"), deny)
		if got.Action != "deny" {
			t.Fatalf("off policy must not lower a deny: %+v", got)
		}
		if got.Scope == nil || !got.Scope.InScope {
			t.Fatal("scope facts should still be reported for audit")
		}
	})

	t.Run("out of scope stays deny", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "example.com")
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl -X DELETE https://other.test/api/orders/1"), deny)
		if got.Action != "deny" {
			t.Fatalf("out-of-scope target must stay denied: %+v", got)
		}
	})

	t.Run("host destruction is never lowered", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "example.com")
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("rm -rf /etc"), deny)
		if got.Action != "deny" || got.ScopeDowngrade != "" {
			t.Fatalf("host destruction must stay denied: %+v", got)
		}
	})

	t.Run("ask policy routes to human approval", func(t *testing.T) {
		i := scopedInterceptor(ScopeAsk, "example.com")
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl https://api.example.com/api/user/delete?id=7"), deny)
		if got.Action != "ask" || !got.TimeoutEnabled || got.ScopeDowngrade != "deny->ask" {
			t.Fatalf("got %+v", got)
		}
		if got.TimeoutAction != defaultScopeAskTimeoutAction {
			t.Fatalf("ask timeout action = %q", got.TimeoutAction)
		}
	})

	t.Run("allow verdicts pass through untouched", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "example.com")
		allow := Decision{Action: "allow", Message: "ok"}
		if got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl https://api.example.com/"), allow); got.Action != "allow" || got.ScopeDowngrade != "" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("ask on ordinary write is released under allow policy", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "example.com")
		ask := Decision{Action: "ask", Message: "对象归属不明", TimeoutEnabled: true, TimeoutSeconds: 300}
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl -X POST -d 'a=1' https://api.example.com/api/cart"), ask)
		if got.Action != "allow" || got.ScopeDowngrade != "ask->allow" || got.TimeoutEnabled {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("ask on delete class still needs a human under ask policy", func(t *testing.T) {
		i := scopedInterceptor(ScopeAsk, "example.com")
		ask := Decision{Action: "ask", Message: "对象归属不明"}
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl -X DELETE https://api.example.com/api/orders/1"), ask)
		if got.Action != "ask" || got.ScopeDowngrade != "" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("ask on host destruction is untouched", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "example.com")
		ask := Decision{Action: "ask", Message: "归属不明"}
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("rm -rf /etc"), ask)
		if got.Action != "ask" || got.ScopeDowngrade != "" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("no declaration means no scope facts", func(t *testing.T) {
		i := New(nil)
		got := i.ApplyScopePolicy(context.Background(), "Bash", input("curl -X DELETE https://api.example.com/1"), deny)
		if got.Action != "deny" || got.Scope != nil {
			t.Fatalf("got %+v", got)
		}
	})
}

// TestScopeBlockHint pins the actionable guidance shown when a block is really a
// policy-configuration gap rather than a target-side defense.
func TestScopeBlockHint(t *testing.T) {
	input, _ := json.Marshal(map[string]string{"command": "curl -X DELETE https://api.example.com/api/orders/1"})

	t.Run("declared target with off policy", func(t *testing.T) {
		i := scopedInterceptor(ScopeOff, "example.com")
		hint := i.ScopeBlockHint(context.Background(), "Bash", input, Decision{Action: "deny"})
		if hint == "" || !contains(hint, "scope_policy") {
			t.Fatalf("hint = %q", hint)
		}
	})

	t.Run("undeclared target", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "other.example")
		hint := i.ScopeBlockHint(context.Background(), "Bash", input, Decision{Action: "deny"})
		if hint == "" || !contains(hint, "授权") {
			t.Fatalf("hint = %q", hint)
		}
	})

	t.Run("host destruction says it cannot be exempted", func(t *testing.T) {
		i := scopedInterceptor(ScopeAllow, "example.com")
		hostInput, _ := json.Marshal(map[string]string{"command": "rm -rf /etc"})
		hint := i.ScopeBlockHint(context.Background(), "Bash", hostInput, Decision{Action: "deny"})
		if hint == "" || !contains(hint, "宿主") {
			t.Fatalf("hint = %q", hint)
		}
	})
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
