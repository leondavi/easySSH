# The easySSH agent skill

[`easyssh/SKILL.md`](easyssh/SKILL.md) teaches an AI agent to use easySSH
through its local Agents API: connections, commands, file transfers, share by
link, tunnels and keys. It is plain Markdown with a shell helper, so it works
with any agent that can run `curl`.

First turn agent access on: open easySSH and click **Agent prompt** in the
title bar. (Pasting that prompt into a chat is enough on its own; the skill
just saves you doing it every time.)

## Claude Code

In easySSH: **Agent prompt** menu → **Install skill for Claude Code**. Or by hand:

```sh
mkdir -p ~/.claude/skills/easyssh
cp agent-skill/easyssh/SKILL.md ~/.claude/skills/easyssh/
```

For one project only, use `<project>/.claude/skills/easyssh/` instead.

## Codex CLI

Put the folder in Codex's skills directory (`~/.codex/skills/easyssh/SKILL.md`
in recent versions), or paste the body of `SKILL.md` into `~/.codex/AGENTS.md`.
Codex's default sandbox blocks network access, 127.0.0.1 included; allow it for
the session (or run with network access) so the agent can reach easySSH.

## Gemini CLI

Save the file as `~/.gemini/easyssh.md` and add this line to
`~/.gemini/GEMINI.md`:

```
@easyssh.md
```

## Any other agent

Paste the **Agent prompt** from easySSH, or point the agent at this file. The
API serves the same text at `GET /v1/skill`, and the full reference at
`GET /v1/help`.
