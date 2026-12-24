# Tool loop guard

OpenCode loads this plugin automatically for this project. It stops an agent from
spending paid model requests on repeating itself. It was added after an agent read
the same test log about 880 times while waiting for a test run.

| Limit | Default | What happens |
|---|---|---|
| `repeats` in the last `window` calls | 3 in 20 | The next identical call is not run, and the agent is told why |
| `blocks` | 3 | After three blocked calls, the session stops |
| `requests` | 300 per user prompt | The session stops |
| `tokens` | About 40 million sent per user prompt | The session stops |

Every request sends the whole chat again, so the same small action costs more in a
long chat. The `tokens` limit allows many requests in a short chat and few in a long
one.

A stopped session makes no more model requests until the user sends a new prompt.
Editing a file clears the repeat count, so rerunning a test after a fix is fine.
Each subagent session has its own limits. Restarting OpenCode clears the counts.

To change a limit, create `.opencode/opencode.json`:

```json
{"plugins": [{"package": "./plugins/tool-loop-guard", "options": {"requests": 500}}]}
```

Test it for free against a fake local model:

```bash
python3 .opencode/plugins/tool-loop-guard/selftest.py
```
