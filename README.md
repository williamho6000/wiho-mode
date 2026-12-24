# wiho-mode

A Claude Code skill for careful engineering work. It finds the real cause, makes the smallest correct change, and checks the result before saying it is done.

This is a modified copy of [pstack](https://github.com/cursor/plugins/tree/main/pstack) by Lauren Tan (poteto), used under the MIT License. It is not affiliated with or endorsed by the author or Cursor.

## Install

```bash
git clone https://github.com/williamho6000/wiho-mode.git
cd wiho-mode
mkdir -p ~/.claude/skills ~/.claude/agents
cp -R skills/wiho-mode ~/.claude/skills/
cp agents/*.md ~/.claude/agents/
```

If you already have `~/.claude/skills/wiho-mode`, remove it before copying. The last command replaces any agents you have named `wiho-agent.md` or `comment-sicko.md`.

Start a new Claude Code session afterwards.

## Use

Type `/wiho-mode` and describe the task.

```
/wiho-mode the save button does nothing on mobile. repro first, then fix
/wiho-mode how does the login flow work?
/wiho-mode interrogate my current branch
/wiho-mode arena design the store for the checkout flow
```

It picks one of 22 playbooks, such as bug fix, feature, refactoring, or investigation, and follows its steps. The bundled skills are not separate commands, so call them through `/wiho-mode <name>`.

Many playbooks start subagents, which use extra tokens. Add "no subagents" for smaller tasks.

## Scan

`/wiho-mode scan <target>` looks for known vulnerabilities (CVEs), outdated versions, and malicious code, and says whether the newest version really fixes each problem. It changes nothing.

| Target | Checks |
| --- | --- |
| `infra` | Everything installed on this machine |
| `frontend`, `backend` | The packages in the project's lockfile |
| `repo [folder, zip, or GitHub link]` | Malicious code and packages in a repo, such as an interview take-home test |
| `vscode [name]` | Installed editor extensions |
| `dompurify`, `ubuntu 26` | One package, tool, or system release |

It needs Python 3. `infra` starts three subagents. It sends public package names and versions to public databases such as OSV, npm, and the VS Code Marketplace. A scan can miss well-hidden malware, so a clean result is not a guarantee.

## Differences from pstack

- Asks before it commits, pushes, merges, opens or comments on a PR, deploys, deletes data, sends messages, or updates tickets. This is an instruction to the model, not a technical lock, so keep Claude Code's permission prompts on.
- Runs as one personal skill instead of a plugin.
- Adds the `scan` skill.
- Has a "This user" section in `skills/wiho-mode/SKILL.md` with the owner's own preferences. Change it to suit you.
- Leaves out the PR watcher script and these skills: `statechart`, `make-bot-ui`, `setup-pstack`, `poteto-help`, `ketchup-video`, `automate-me`, `create-formal-verification-skill`, and `maintain-formal-verification-skill`.

Based on pstack 0.15.51, commit `200f83121db39557df1aaed3bd11738d6b4f2eff`.

## Uninstall

```bash
rm -r ~/.claude/skills/wiho-mode
rm ~/.claude/agents/wiho-agent.md ~/.claude/agents/comment-sicko.md
```

## License

MIT. See [LICENSE](LICENSE).
