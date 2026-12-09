package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestConnectMCPAimy verifies the bundled aimy-skill MCP server end to end: the
// seeded row uses ${ARTEX_DIR} so it stays path-independent, and connectMCP must
// expand it before spawning `python -m aimy_mcp.server`. Skipped when python or the
// vendored tree is absent, so a plain `go test` on a machine without the toolkit
// stays green.
func TestConnectMCPAimy(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		python, err = exec.LookPath("python3")
	}
	if err != nil {
		t.Skip("python not found on PATH")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	vendored := filepath.Join(root, "integrations", "aimy-skill", "aimy_mcp", "server.py")
	if _, err := os.Stat(vendored); err != nil {
		t.Skipf("vendored aimy-skill missing: %v", err)
	}
	t.Setenv("ARTEX_DIR", root)

	env, _ := json.Marshal(map[string]string{"PYTHONPATH": "${ARTEX_DIR}/integrations/aimy-skill"})
	args, _ := json.Marshal([]string{"-m", "aimy_mcp.server"})
	srv := &db.MCPServer{
		Name:      "aimy",
		Transport: "stdio",
		Command:   python,
		Args:      args,
		Env:       env,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	cl, err := connectMCP(ctx, srv)
	if err != nil {
		t.Fatalf("connectMCP: %v", err)
	}
	defer cl.Close()

	tools, err := cl.Tools(ctx)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if len(tools) < 100 {
		t.Fatalf("expected the full aimy command set, got %d tools", len(tools))
	}
	// Tools are exposed as mcp__<server>__<command> (norma/mcp.ToolName), so match
	// on the suffix rather than the bare command name.
	want := map[string]bool{"sqlcheck": false, "xsscheck": false, "pointscan": false}
	for _, tool := range tools {
		name := tool.Name()
		for cmd := range want {
			if strings.HasSuffix(name, "__"+cmd) {
				want[cmd] = true
			}
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("tool %q missing from aimy MCP tool list", name)
		}
	}
}

// TestExpandMCPEnv pins the ${ARTEX_DIR} substitution the seed relies on.
func TestExpandMCPEnv(t *testing.T) {
	t.Setenv("ARTEX_DIR", `D:\artex`)
	if got := expandMCPEnv("${ARTEX_DIR}/integrations/aimy-skill"); got != `D:\artex/integrations/aimy-skill` {
		t.Fatalf("expandMCPEnv = %q", got)
	}
	if got := expandMCPEnv("plain"); got != "plain" {
		t.Fatalf("no-dollar fast path changed the value: %q", got)
	}
	if got := expandMCPEnv("${MISSING_VAR}/x"); !strings.HasPrefix(got, "/x") {
		t.Fatalf("unknown var should expand to empty, got %q", got)
	}
}
