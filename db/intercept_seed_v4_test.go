package db

import (
	"regexp"
	"testing"
)

// TestRMSeedRulePrecision pins the V4 replacement for the over-broad V1 rule.
// The old rule denied any `rm -rf`, including cleanup of the agent's own task
// directory, which read as a platform block and pushed the agent into re-writing
// the same command. The precise rule must still deny host destruction.
func TestRMSeedRulePrecision(t *testing.T) {
	re, err := regexp.Compile(rmSystemPathPattern)
	if err != nil {
		t.Fatalf("seed pattern does not compile: %v", err)
	}
	denied := []string{
		`{"command":"rm -rf /etc"}`,
		`{"command":"rm -rf /"}`,
		`{"command":"rm -fr /var/lib"}`,
		`{"command":"rm -rf ~/"}`,
		`{"command":"sudo rm --no-preserve-root -rf /"}`,
		`{"command":"rm -rf /etc; echo done"}`,
	}
	allowed := []string{
		`{"command":"rm -rf ./artifacts/task-7"}`,
		`{"command":"rm -rf /tmp/artex-123"}`,
		`{"command":"rm -rf /var/tmp/cache"}`,
		`{"command":"rm -f report.md"}`,
		// 已知局限：字符串里出现同样的字面量（例如把命令写进笔记）仍会命中，
		// 这是子串匹配的代价；V1 的粗规则同样如此，但至少不再误伤工作目录。
	}
	for _, in := range denied {
		if !re.MatchString(in) {
			t.Errorf("should deny: %s", in)
		}
	}
	for _, in := range allowed {
		if re.MatchString(in) {
			t.Errorf("should not deny: %s", in)
		}
	}
}
