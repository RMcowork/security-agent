# Security Review Agent

This file is now an index. The design was split into two documents:

| Document | Answers |
|---|---|
| [spec.md](spec.md) | What the agent must do: goals, scope file, functional and safety requirements, OWASP 2025 coverage, acceptance criteria, known gaps |
| [architecture.md](architecture.md) | How it is built: agents and their tools, harness modules, decisions, trust boundaries, provider questions, Lesson 12 mapping, how to add a scanner, test strategy |

| [docs/infographic.html](docs/infographic.html) | The one-page picture: the problem, who it is for, what it does, how it works, what the report looks like, how well it did on the test app |

Other files:

- `scope.example.json`: template for the mandatory authorization file
- `.claude/agents/`: `security-reviewer`, `web-recon-scanner`, `code-auditor`, `security-auditor`, `finding-triager`
- `secagent/`: the scope-gated harness (`python3 -m secagent preflight | web | code | report`)
- `tests/`: unit and live tests, plus the bakery fixtures and the blind-audit results
- `Security and Privacy.pdf`: Lesson 12 source material

Quick start:

```bash
cp scope.example.json scope.json        # fill in every REPLACE field
python3 -m secagent preflight
python3 -m secagent web  --scope scope.json --target https://staging.yourdomain.tld --out reports/q4
python3 -m secagent code --scope scope.json --path /path/to/your/repo --out reports/q4
```
