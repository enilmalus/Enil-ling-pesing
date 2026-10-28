# Enil Ling Pesing

[中文](README.zh-CN.md) · **English**

A full-workflow Agent Skill for penetration testing, security research, and vulnerability discovery.

> ⚠️ **Authorized testing only**: This skill is intended for internal penetration projects, SRC / bug bounty platforms, CTFs, self-built labs, or third-party assets with written authorization. You must hold legal testing authorization for the target and comply with local laws and platform rules. The author assumes no responsibility for any misuse.

## Features

- **Staged checkpoint workflow**: each phase has a MUST output; you cannot advance to the next phase without passing it
- **31 vulnerability playbooks**: SQLi / XSS / SSRF / IDOR / RCE / deserialization / XXE / SSTI / business logic / OAuth-JWT-SAML / GraphQL / race conditions / request smuggling / WAF bypass / API testing / unauthorized access / information disclosure / path traversal / CSRF-open redirect / CORS-Host header / NoSQL / LLM prompt injection / mobile-IoT / cloud / CSV-Excel formula injection / WebSocket (CSWSH) / prototype pollution / LDAP-XPath injection / mass assignment / encoding & charset boundary / pre-auth surface
- **Anti-hallucination hard constraints**: payloads must come from references / tool output / verified online sources; never generate from memory; no conclusion without evidence
- **China SRC dictionaries**: fingerprints for Seeyon / Tongda / Weaver / Yonyou / Kingdee / Landray and other OA, default credentials, high-frequency parameters
- **Stack identification & per-stack routing**: five-layer fingerprinting (headers / cookies / suffixes / error pages / frontend) → a 7-language × 9-class attack-surface matrix. Wrong stack = the whole round uses the wrong payloads
- **Signal-driven reflex tables**: feature → first test, observation → hypothesis → immediate check, stuck → pivot (with a 2h-per-point / 1-day-per-site timebox) and 14 small-bug → bigger-bug chains
- **False-positive decision trees**: signature/CSRF missing, interface-name guessing, server-side fetch ≠ SSRF, user-defined fields, automation hits — plus a "water-hole" demotion list, so low-value findings never reach the report
- **JS reverse engineering & encrypted traffic**: deciding whether reversing is worth it, Burp plugin choice by blocker, breakpoint locating, AES/DES/RSA/Hash/SM algorithm identification, `sign` reconstruction, jsrpc calling the site's own crypto function
- **EDU SRC / CNVD**: industry playbook, what makes a flaw "generic", the evidence standard for case counts, and a batch workflow that opens with a compliance gate
- **Parallel orchestration**: when ≥2 units can progress independently, subagents run in parallel under one quota / state-partition / isolation protocol; the main process merges receipts, resolves conflicts and owns the final report — brute force, races, time-blind and write probes stay serial

## Installation

```bash
git clone https://github.com/enilmalus/Enil-ling-pesing.git
ln -s "$(pwd)/Enil-ling-pesing" ~/.claude/skills/enil-ling-pesing
```

Restart the Claude Code session for it to take effect.

## Usage

Triggers when any of the following matches:

- "penetration testing / red team / security assessment / vulnerability hunting / lab"
- "SRC / bug bounty / crowdtesting"
- "security research / vulnerability reproduction / CVE analysis"
- A target domain / IP / API / APP is given and testing is requested

## Directory Structure

```
├── SKILL.md               # Main workflow: phases + routing table + hard constraints
└── references/
    ├── playbooks/         # 31 vulnerability playbooks + arch-detect (stack routing)
    ├── notes/             # Field methodology notes (AD, privesc, China CMS/authz, incident traceback, .NET client RE, toolbox, binary pwn)
    ├── dictionaries/      # China fingerprints / default credentials / parameters
    └── templates/         # Report / state-tracking templates
```

## Sources

Playbook content is adapted from (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):

- [MyuriKanao/src-hunter-skill](https://github.com/MyuriKanao/src-hunter-skill)
- [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
- [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red)
- and authoritative public sources such as PayloadsAllTheThings / SecLists / PortSwigger / HackTricks

## License

[MIT](LICENSE)
