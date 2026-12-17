# Admiral plugin for Claude Code

Operate an [Admiral](https://admrl.co) robot and edge device fleet from Claude Code: find devices,
read logs and metrics, diagnose failures, edit configurations and run canary rollouts. Every change
is previewed first and needs your explicit confirmation.

The plugin bundles:

- the Admiral MCP server from this repository, run with `uvx` (needs [uv](https://docs.astral.sh/uv/));
- the `admiral-fleet` skill, which tells Claude which tools to use and in what order.

## Install

```
/plugin marketplace add AdmrlOS/admiral-mcp
/plugin install admiral@admiral
```

## Credentials

Create a Personal API Token in app.admrl.co under **Account > API tokens** (the secret is shown
once), then export it before starting Claude Code:

```bash
export ADMRL_API_TOKEN_ID=...
export ADMRL_API_SECRET_KEY=...
export ADMRL_ORG_ID=...   # only if the token sees more than one organisation
```

No Admiral account yet? The Free plan covers up to five devices: https://app.admrl.co/signup

## Try

- "Which devices are offline?"
- "Why is the kiosk in the lobby crash looping?"
- "Roll the new image out to the warehouse fleet."
