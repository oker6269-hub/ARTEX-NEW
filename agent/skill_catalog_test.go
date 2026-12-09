package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// skillRef matches a ${SKILL_DIR}/relative/path reference in a skill body.
var skillRef = regexp.MustCompile(`\$\{SKILL_DIR\}/([A-Za-z0-9_./-]+)`)

// TestShippedSkillCatalog guards the filesystem skill catalog that ships with the
// repo. A broken SKILL.md frontmatter does not fail loading — it silently yields an
// empty description, which drops the skill from the model's discovery line while
// leaving it invokable. That is exactly the failure mode a shipped catalog must not
// have, so assert the contract here instead of discovering it in a task.
func TestShippedSkillCatalog(t *testing.T) {
	dir := "../skills"
	reg, err := skill.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir(%s): %v", dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	loaded := map[string]skill.Skill{}
	for _, s := range reg.List() {
		loaded[filepath.Base(s.Dir)] = s
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if _, err := os.Stat(filepath.Join(dir, name, "SKILL.md")); err != nil {
			continue // not a skill directory
		}
		s, ok := loaded[name]
		if !ok {
			t.Errorf("%s: SKILL.md exists but the skill did not load", name)
			continue
		}
		if s.Name != name {
			t.Errorf("%s: frontmatter name %q must equal the directory name", name, s.Name)
		}
		if strings.TrimSpace(s.Description) == "" {
			t.Errorf("%s: empty description — frontmatter is not valid YAML (the model cannot discover this skill)", name)
		}
		if len(s.Description) > 1024 {
			t.Errorf("%s: description is %d chars (spec limit 1024)", name, len(s.Description))
		}
		// Runaway guard, not a style rule: a skill body is loaded wholesale on
		// invoke, so a multi-thousand-line body means someone pasted a knowledge
		// base in instead of a procedure. Vendored bundles (Claude-BugHunter) are
		// reference-grade by design — they carry the marker line and are exempt.
		vendored := strings.Contains(strings.Join(strings.SplitN(s.Instructions, "\n", 5), "\n"), "来源：elementalsouls/Claude-BugHunter")
		if n := len(strings.Split(s.Instructions, "\n")); n > 600 && !vendored {
			t.Errorf("%s: body is %d lines; move detail into references/ and keep the body procedural", name, n)
		}
		for _, m := range skillRef.FindAllStringSubmatch(s.Instructions, -1) {
			rel := strings.TrimSuffix(m[1], ".")
			if _, err := os.Stat(filepath.Join(s.Dir, filepath.FromSlash(rel))); err != nil {
				t.Errorf("%s: referenced file missing: ${SKILL_DIR}/%s", name, rel)
			}
		}
	}

	// The Skill tool re-renders the available-skills block every turn and degrades
	// to name-only once the budget is hit, which silently removes the "when to use"
	// signal. Assert the whole shipped catalog still fits.
	const listingBudget = 16000
	if listing := reg.Listing(); len(listing) > listingBudget {
		t.Errorf("skill listing is %d chars (budget %d); compress descriptions before adding more skills", len(listing), listingBudget)
	}
}
