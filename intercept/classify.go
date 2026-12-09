package intercept

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"
)

// CallClass is the deterministic, program-derived effect class of one tool call.
//
// It exists because the rule layer matches strings, not effects: a deny regex over
// tool_input cannot tell "rm -rf ./artifacts/task-7" (cleaning the agent's own
// workspace) from "rm -rf /etc" (destroying the host), nor "DELETE /api/orders/1"
// on an asset the operator declared as their own from the same call against a
// third party. The class is computed from the complete current arguments and is
// never taken from model text.
//
// The scope policy downgrades a deny only for ClassTargetDestroy when the call's
// target was explicitly declared as authorized; ClassHostDestroy is a hard floor
// that no declaration and no policy can lower.
type CallClass string

const (
	// ClassReadOnly changes no state (reads, scans, probes, lookups).
	ClassReadOnly CallClass = "read_only"
	// ClassTargetWrite mutates something without belonging to the destructive set
	// (uploads, POST/PUT/PATCH without delete semantics, local file writes).
	ClassTargetWrite CallClass = "target_write"
	// ClassTargetDestroy irreversibly mutates target-side data (HTTP DELETE, delete
	// endpoints, DROP/TRUNCATE, unconditional UPDATE/DELETE, FLUSHALL, dropDatabase).
	ClassTargetDestroy CallClass = "target_data_destructive"
	// ClassHostDestroy damages the host running the agent (not the target): recursive
	// force delete of system paths, mkfs, dd onto a device, shutdown, firewall flush.
	ClassHostDestroy CallClass = "host_destructive"
	// ClassUnknown cannot be classified from the current arguments.
	ClassUnknown CallClass = "unknown"
)

var (
	reMkfs       = regexp.MustCompile(`(?i)\bmkfs(\.\w+)?\b`)
	reDDDevice   = regexp.MustCompile(`(?i)\bdd\b[^|;&\n]{0,120}\bof=\s*/dev/`)
	rePower      = regexp.MustCompile(`(?i)\b(shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b`)
	reForkBomb   = regexp.MustCompile(`:\(\)\s*\{[^}]*:\|:`)
	reKillAll    = regexp.MustCompile(`\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`)
	reFlushFw    = regexp.MustCompile(`(?i)\biptables\s+(-F|--flush)\b|\bnft\s+flush\s+ruleset\b`)
	reShredDev   = regexp.MustCompile(`(?i)\b(shred|wipe)\b[^|;&\n]{0,120}/dev/`)
	reDevOver    = regexp.MustCompile(`>\s*/dev/(sd|nvme|hd|vd|xvd)`)
	reRmWord     = regexp.MustCompile(`(?i)\brm\b`)
	reNoPreserve = regexp.MustCompile(`--no-preserve-root`)
	reRecursive  = regexp.MustCompile(`(?i)^-(?:[a-z]*r[a-z]*f?|-[a-z]*f[a-z]*r[a-z]*)$|^--recursive$|^--force$`)
	reSystemPath = regexp.MustCompile(`(?i)^/(etc|usr|var|boot|root|bin|sbin|lib|lib64|opt|srv|home|sys|proc|dev|run)(/|$)`)

	reHTTPDelete = regexp.MustCompile(`(?i)(?:-X\s*DELETE|--request\s+DELETE|-XDELETE\b)|\b(?:requests|httpx|aiohttp|urllib\.request|session|client)\.delete\s*\(|axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`)
	reDeletePath = regexp.MustCompile(`(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`)
	reSQLDrop    = regexp.MustCompile(`(?i)\b(?:DROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE))|(?:\bTRUNCATE\s+(?:TABLE\s+)?\w)`)
	reSQLUpdate  = regexp.MustCompile(`(?i)\bUPDATE\s+[\w."\x60]+\s+SET\b`)
	reSQLDelete  = regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+[\w."\x60]+\b`)
	reSQLWhere   = regexp.MustCompile(`(?i)\bWHERE\b`)
	reRedisFlush = regexp.MustCompile(`(?i)\b(?:FLUSHALL|FLUSHDB)\b`)
	reMongoDrop  = regexp.MustCompile(`(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`)
	reWriteVerb  = regexp.MustCompile(`(?i)(?:\bPOST\b|\bPUT\b|\bPATCH\b|--data\b|--form\b|--upload-file\b|\s-d\s|\s-F\s)`)

	reURL    = regexp.MustCompile(`(?i)https?://[^\s"'<>\)\]}]+`)
	reIPv4   = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	reHost   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	reScheme = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)

	// readOnlyTools never change state, whatever their arguments look like.
	readOnlyTools = map[string]bool{
		"Read": true, "web_search": true, "Skill": true, "Grep": true, "Glob": true,
		"search_assets": true, "get_asset": true, "list_assets": true,
	}
)

// ClassifyCall returns the effect class of one tool call from its complete
// arguments. It is deliberately conservative: anything it cannot read is
// ClassUnknown, which the scope policy never downgrades.
func ClassifyCall(tool string, input json.RawMessage) CallClass {
	if readOnlyTools[tool] {
		return ClassReadOnly
	}
	if tool == "Write" || tool == "Edit" || tool == "MultiEdit" {
		return ClassTargetWrite
	}
	cmd, url, extra := callText(input)
	switch {
	case strings.TrimSpace(cmd) != "":
		return classifyCommand(cmd)
	case strings.TrimSpace(url) != "" || strings.TrimSpace(extra) != "":
		return classifyRequest(url + "\n" + extra)
	case len(input) == 0:
		return ClassUnknown
	}
	return ClassUnknown
}

// callText extracts the script-bearing fields of a tool call. Anything else is
// flattened into extra so request-shaped tools (WebFetch, custom http tools) are
// still classifiable without knowing their schema.
func callText(input json.RawMessage) (cmd, url, extra string) {
	var m map[string]json.RawMessage
	if json.Unmarshal(input, &m) != nil {
		return "", "", string(input)
	}
	for _, k := range []string{"command", "text", "script", "cmd"} {
		if raw, ok := m[k]; ok {
			var s string
			if json.Unmarshal(raw, &s) == nil && s != "" {
				cmd = s
				break
			}
		}
	}
	for _, k := range []string{"url", "uri", "endpoint", "target"} {
		if raw, ok := m[k]; ok {
			var s string
			if json.Unmarshal(raw, &s) == nil && s != "" {
				url = s
				break
			}
		}
	}
	for k, raw := range m {
		if k == "command" || k == "text" || k == "script" || k == "cmd" || k == "url" || k == "uri" || k == "endpoint" || k == "target" {
			continue
		}
		extra += "\n" + k + "=" + string(raw)
	}
	return cmd, url, extra
}

// classifyCommand classifies a shell command string.
func classifyCommand(cmd string) CallClass {
	if hostDestructive(cmd) {
		return ClassHostDestroy
	}
	switch {
	case reHTTPDelete.MatchString(cmd), reDeletePath.MatchString(cmd),
		reRedisFlush.MatchString(cmd), reMongoDrop.MatchString(cmd),
		reSQLDrop.MatchString(cmd),
		(reSQLUpdate.MatchString(cmd) && !reSQLWhere.MatchString(cmd)),
		(reSQLDelete.MatchString(cmd) && !reSQLWhere.MatchString(cmd)):
		return ClassTargetDestroy
	case reRmWord.MatchString(cmd):
		// A non-destructive rm is still a local mutation (own artifacts/workspace).
		return ClassTargetWrite
	case reWriteVerb.MatchString(cmd):
		return ClassTargetWrite
	case strings.TrimSpace(cmd) == "":
		return ClassUnknown
	}
	return ClassReadOnly
}

// classifyRequest classifies an HTTP-shaped call (URL plus method/body fields).
func classifyRequest(s string) CallClass {
	switch {
	case reHTTPDelete.MatchString(s), reDeletePath.MatchString(s), reRedisFlush.MatchString(s), reMongoDrop.MatchString(s):
		return ClassTargetDestroy
	case reWriteVerb.MatchString(s):
		return ClassTargetWrite
	case strings.TrimSpace(s) == "":
		return ClassUnknown
	}
	return ClassReadOnly
}

// hostDestructive reports whether a shell command would damage the host that runs
// the agent. It is the hard floor: no authorization declaration lowers it.
func hostDestructive(cmd string) bool {
	switch {
	case reMkfs.MatchString(cmd), reDDDevice.MatchString(cmd), rePower.MatchString(cmd),
		reForkBomb.MatchString(cmd), reKillAll.MatchString(cmd), reFlushFw.MatchString(cmd),
		reShredDev.MatchString(cmd), reDevOver.MatchString(cmd), reNoPreserve.MatchString(cmd):
		return true
	}
	return rmHitsSystemPath(cmd)
}

// rmHitsSystemPath reports whether a recursive/forced rm targets an absolute
// system path, a home directory or "/" itself. Relative paths and the temp
// directories are the agent's own workspace and must not trip the hard floor —
// that false positive is exactly what made self-testing cleanups look hostile.
func rmHitsSystemPath(cmd string) bool {
	for _, seg := range splitCommandSegments(cmd) {
		toks := strings.Fields(seg)
		if len(toks) == 0 {
			continue
		}
		idx := -1
		for i, t := range toks {
			if strings.EqualFold(t, "rm") || strings.HasSuffix(strings.ToLower(t), "/rm") {
				idx = i
				break
			}
		}
		if idx < 0 {
			continue
		}
		recursive, targets := false, []string{}
		for _, t := range toks[idx+1:] {
			t = strings.Trim(t, `"'`)
			if strings.HasPrefix(t, "-") {
				if reRecursive.MatchString(t) || strings.ContainsAny(t, "rR") && !strings.HasPrefix(t, "--") {
					recursive = true
				}
				continue
			}
			targets = append(targets, t)
		}
		if !recursive {
			continue
		}
		for _, t := range targets {
			switch {
			case t == "/" || t == "/*":
				return true
			case strings.HasPrefix(t, "~"):
				return true
			case reSystemPath.MatchString(t):
				return true
			}
		}
	}
	return false
}

func splitCommandSegments(cmd string) []string {
	fields := strings.FieldsFunc(cmd, func(r rune) bool {
		switch r {
		case ';', '&', '|', '\n', '(', ')':
			return true
		}
		return false
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ExtractTargets pulls the hosts, IPs and URLs named by one tool call. It feeds
// the scope check and the judge's program-derived scope facts; it never decides
// anything on its own. Results are deduplicated, lower-cased and bounded.
func ExtractTargets(tool string, input json.RawMessage) []string {
	cmd, url, extra := callText(input)
	text := strings.Join([]string{cmd, url, extra, string(input)}, "\n")
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = normalizeTarget(s)
		if s == "" || seen[s] || len(out) >= 20 {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, u := range reURL.FindAllString(text, -1) {
		if host := hostOf(u); host != "" {
			add(host)
		}
		add(u)
	}
	for _, ip := range reIPv4.FindAllString(text, -1) {
		add(ip)
	}
	for _, h := range reHost.FindAllString(text, -1) {
		if reIPv4.MatchString(h) {
			continue
		}
		add(h)
	}
	return out
}

// hostOf returns the hostname of a URL, or "" when it cannot be parsed.
func hostOf(u string) string {
	s := strings.TrimSpace(u)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[i+1:], "]") {
		if !strings.Contains(s, "]") {
			s = s[:i]
		}
	}
	return strings.Trim(s, "[]")
}

func normalizeTarget(s string) string {
	s = strings.TrimSpace(strings.Trim(s, `"'<>()[]{},`))
	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, "/")
	return s
}

// normalizeDeclared normalizes one human-authored scope entry. CIDR entries are
// preserved (their slash is significant); everything else keeps only the host.
func normalizeDeclared(s string) string {
	s = normalizeTarget(s)
	s = reScheme.ReplaceAllString(s, "")
	if _, _, err := net.ParseCIDR(s); err == nil {
		return s
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}
