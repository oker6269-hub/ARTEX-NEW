#!/usr/bin/env python3
"""gen-aimy-refs.py — 从 vendored aimy-skill 重新生成技能参考文件。

产物（相对仓库根）：
  skills/aimy-toolkit/references/command-map.md   111 条命令，按 10 组分类 + 必填参数
  skills/aimy-toolkit/references/payload-seeds.md 16 个 payload_seeds YAML 的类目/条数/代表样本

用法（在仓库根执行）：
  python scripts/gen-aimy-refs.py

依赖：vendored 代码本身（integrations/aimy-skill）+ PyYAML。
升级上游后重跑本脚本即可刷新，不要手改生成的两个 md。
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(ROOT, "integrations", "aimy-skill")
REFS = os.path.join(ROOT, "skills", "aimy-toolkit", "references")

GROUPS = [
    ("侦察与资产面", ["portscan", "pointscan", "dirfuzz", "recon", "domain", "crawl", "batch-recon",
                 "api-surface", "surface-matrix", "cms-fingerprint", "param-mine", "wordgen", "fuzz",
                 "fuzz-engine", "payload-mutate"]),
    ("注入类", ["sqlcheck", "sqli-blind", "sqli-oob", "sqli-second-order", "sqli-weaponize", "sqli-rce",
             "xsscheck", "xss-validate", "xss-verify", "xss-store", "dom-xss", "cmdi", "ssti", "ssti-store",
             "ssrf", "ssrf-pwn", "ssrf-lateral", "nosqli", "lfi", "xxe", "deser", "deser-weaponize",
             "proto-pollution"]),
    ("认证与会话", ["auth-bypass", "auth-default-creds", "auth-cookie-tamper", "auth-header-injection",
               "auth-method-bypass", "auth-mass-assignment", "jwt", "jwt-attack", "jwt-exploit", "saml-sso",
               "login", "unauth", "idor"]),
    ("业务逻辑与竞态", ["bizlogic", "bizlogic-v2", "race", "race-profile", "poja", "workflow",
                 "workflow-trace", "deviation", "constraint"]),
    ("协议与浏览器面", ["smuggler", "smuggle", "hpp", "crlf-injection", "open-redirect", "cors",
                 "clickjacking", "web-cache", "graphql", "graphql-abuse"]),
    ("利用链与落地", ["chain", "chain-sqli-lfi", "chain-sqli-auth", "chain-ssrf-lfi", "upload-shell",
                "webshell", "file-upload", "reverse-shell"]),
    ("自动化编排", ["deepscan", "quickscan", "autohunt", "auto"]),
    ("代码/二进制/移动端/云", ["code-audit", "binary-scan", "mobile-scan", "cloud-pwn"]),
    ("凭据与泄露", ["weakpass", "leak-scan"]),
    ("流量与辅助", ["proxy", "capture", "verify", "doctor", "list", "manifest", "kali"]),
]


def dump_commands() -> list[dict]:
    """在 vendored 目录内导入 aimy，导出命令契约（name/desc/params/required）。"""
    cwd = os.getcwd()
    sys.path.insert(0, VENDOR)
    os.chdir(VENDOR)
    try:
        import main as _main  # noqa: PLC0415  (需要 cwd 在 vendored 根)
        from cli.arg_parsers import build_parser  # noqa: PLC0415
        from cli.check_commands import COMMAND_SPECS, build_dispatcher  # noqa: PLC0415
        from tools.manifest import (  # noqa: PLC0415
            command_funcs, list_commands, list_nested_commands, nested_command_funcs,
        )

        dispatchers = {n: build_dispatcher(s, _main._sess, _main._output) for n, s in COMMAND_SPECS.items()}
        parser = build_parser(dispatchers)
        funcs = command_funcs(parser)
        funcs.update(nested_command_funcs(parser))
        cmds = [c for c in list_commands(parser) + list_nested_commands(parser)
                if callable(funcs.get(c["name"]))]
        return [{
            "name": c["name"],
            "desc": (c.get("description") or "").strip(),
            "params": [p["name"] for p in c.get("parameters", [])],
            "required": [p["name"] for p in c.get("parameters", []) if p.get("required")],
        } for c in cmds]
    finally:
        os.chdir(cwd)


def write_command_map(cmds: list[dict]) -> str:
    by_name = {c["name"]: c for c in cmds}
    seen: set[str] = set()
    out = ["# aimy-skill 命令地图（MCP 工具名 = 命令名）\n",
           "上游：Prohao42/aimy-skill v3.8.1（MIT）。本文件由 `scripts/gen-aimy-refs.py` 从 vendored 代码自动生成，"
           f"共 {len(cmds)} 个命令。ARTEX 通过 stdio MCP 暴露它们，**工具名就是命令名**"
           "（实际调用名带前缀 `mcp__aimy__`），参数与 `python main.py <cmd> --help` 一致。\n",
           "> 全局参数（每个工具都有，可不传）：`timeout` `session_file` `session_id` `mode`(rookie/veteran) "
           "`format`(json/jsonl) `delay` `kali_*`。\n"]
    for title, names in GROUPS:
        rows = []
        for n in names:
            c = by_name.get(n)
            if not c or n in seen:
                continue
            seen.add(n)
            rows.append("| `%s` | %s | %s |" % (n, (c["desc"] or "—").replace("|", "\\|"),
                                                "、".join(c["required"]) or "—"))
        if rows:
            out += [f"## {title}\n", "| 命令 | 作用 | 必填参数 |", "|---|---|---|"] + rows + [""]
    rest = [c for c in cmds if c["name"] not in seen]
    if rest:
        out += ["## 其它\n", "| 命令 | 作用 | 必填参数 |", "|---|---|---|"]
        out += ["| `%s` | %s | %s |" % (c["name"], (c["desc"] or "—").replace("|", "\\|"),
                                        "、".join(c["required"]) or "—") for c in rest]
        out.append("")
    text = "\n".join(out)
    open(os.path.join(REFS, "command-map.md"), "w", encoding="utf-8", newline="\n").write(text)
    return f"command-map.md: {len(cmds)} cmds, {len(seen)} grouped"


def write_payload_seeds() -> str:
    import yaml  # noqa: PLC0415

    seeds_dir = os.path.join(VENDOR, "payload_seeds")
    rows, errs = [], []
    for fn in sorted(os.listdir(seeds_dir)):
        if not fn.endswith(".yml"):
            continue
        try:
            data = yaml.safe_load(open(os.path.join(seeds_dir, fn), encoding="utf-8")) or {}
        except Exception as e:  # 上游个别文件不是严格 YAML，跳过并记录
            errs.append((fn, str(e).splitlines()[0][:80]))
            continue
        for cls, cats in (data.get("seeds") or {}).items():
            if not isinstance(cats, dict):
                continue
            total, samples = 0, []
            for _cat, items in cats.items():
                if not isinstance(items, list):
                    continue
                total += len(items)
                for it in items[:1]:
                    if isinstance(it, dict) and it.get("raw"):
                        samples.append(it["raw"])
            rows.append((fn, cls, total, len(cats), samples[:3]))
    out = ["# aimy-skill 载荷种子（payload_seeds）\n",
           "上游 Prohao42/aimy-skill v3.8.1（MIT）。源文件在 `integrations/aimy-skill/payload_seeds/*.yml`，"
           "结构为 `seeds.<类>.<子类>[] = {raw, dbms, ctx}`；`ctx` 标注适用上下文，`dbms` 用于按方言筛选。"
           "**这里只列清单与代表样本，完整列表用 grep 取原文**：\n",
           "```bash\ngrep -n \"raw:\" integrations/aimy-skill/payload_seeds/mysql.yml\n```\n",
           "| 文件 | 类 | 条数 | 子类 | 代表样本 |", "|---|---|---|---|---|"]
    for fn, cls, total, ncat, samples in rows:
        s = " · ".join("`%s`" % x.replace("|", "\\|").replace("`", "'")[:60] for x in samples) or "—"
        out.append(f"| `{fn}` | {cls} | {total} | {ncat} | {s} |")
    if errs:
        out.append("\n> 未能解析（非严格 YAML，按需 grep）：" + "、".join(f"`{f}`" for f, _ in errs))
    out += ["", "## 用法\n",
            "1. **优先用命令而不是手抄载荷**：`sqlcheck`/`xsscheck`/`ssti` 等内部已按 dbms 与上下文筛种子，返回结构化 JSON。",
            "2. **需要定制变体时**再读 yml，把 `raw` 拷进 `fuzz`/`payload-mutate` 或手工请求。",
            "3. **WAF 绕过**优先改编码与分隔符（见 `injection-variation-matrix` 的编码梯），不要只换关键字。",
            "4. 每次只用**最小可复现**样本做证明，不要在真实业务表上跑批量提取。"]
    open(os.path.join(REFS, "payload-seeds.md"), "w", encoding="utf-8", newline="\n").write("\n".join(out))
    return f"payload-seeds.md: {len(rows)} rows, {len(errs)} unparsed"


def main() -> int:
    if not os.path.isdir(VENDOR):
        print(f"vendored tree missing: {VENDOR}", file=sys.stderr)
        return 1
    os.makedirs(REFS, exist_ok=True)
    cmds = dump_commands()
    print(write_command_map(cmds))
    print(write_payload_seeds())
    print(json.dumps({"refs": REFS}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
