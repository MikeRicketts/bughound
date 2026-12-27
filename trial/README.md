# Reading-only model trial

**Finished on 2026-12-23: 4 of 5 known bugs found. Kept as a record. The tool itself is in `hunter/` and `setup/`.**

Python standard library only. Run directly as `mr`; no sudo or container is used.
The script calls only `http://127.0.0.1:11434/api/chat`, without an authorization
header or API-key handling. Supported models are exactly:

- `deepseek-v4.1-flash:1214-cloud`
- `kimi-k3.1-pro:cloud`

## Run

From `/home/mr/bughunter`, replace `CASE_NAME` with the operator-selected folder
name and run one model per command:

```bash
python3 trial/read_trial.py --case /home/mr/trial-cases/CASE_NAME --model deepseek-v4.1-flash:1214-cloud
python3 trial/read_trial.py --case /home/mr/trial-cases/CASE_NAME --model kimi-k3.1-pro:cloud
```

For three independent repetitions of the same model/case:

```bash
python3 trial/read_trial.py --case /home/mr/trial-cases/CASE_NAME --model deepseek-v4.1-flash:1214-cloud --repeat 3
```

Each repeat has a fresh conversation. The task and tools are identical across
cases and models. Case code is read as untrusted data and is never executed,
imported, installed, or built. There is no scoring.

## Limits and output

Defaults: 60 model turns, 1,800 seconds, and 4,000,000 reported input tokens per
run. Tool results default to 32 KiB and file reads to 4 MiB. Directory listings
show 200 entries. Searches show 100 matches globally, at most 5 per file with a
count of the rest, and 300 characters per shown line. All cuts are reported.
Limits are configurable with:

```text
--max-turns N --max-seconds N --max-input-tokens N
--max-result-bytes N --max-file-bytes N
--max-list-entries N --max-search-results N
--search-per-file N --search-line-chars N
--request-timeout-seconds N --retry-base-seconds N
```

Near a limit, the script asks once for the final report and closes tools. Closed
tool calls receive at most two reminders and are never executed. Three non-report
continuation replies and one malformed-report retry are allowed. Timeouts,
connection errors, HTTP 429 and 5xx get up to three increasing-wait retries within
the time limit; other 4xx errors do not. Every retry is recorded. Input tokens
come from Ollama's `prompt_eval_count` and are checked between responses; a server
response can therefore carry the total past the cap before the next call is
refused. No tokenizer or extra dependency is used.

Each run creates `runs/trial/<UTC>-<case>-<model>-<n>/` containing:

- `transcript.jsonl`: messages, model metadata, tool calls/results, and errors.
- `report.json`: `status` and `findings`; incomplete runs use `findings: null`,
  never an empty “no bugs” result.
- `summary.json`: requested/reported model, settings, turns, tokens, largest
  prompt, time, `files_read` (read_file only), `files_matched` (displayed search
  matches), retry/limit flags, and end reason.

Findings use `type`, `file`, `line_range`, `entry_point`, `attacker_input_path`,
`checks_considered`, and numeric `confidence`. Plain JSON and JSON-fenced reports
are accepted. At most five findings are retained, sorted by confidence
highest first. A valid empty findings array is allowed. People review all output.

## Tests

Tests use a fake local HTTP server and a generated harmless folder. They make no
real model call and do not access real cases:

```bash
python3 -m unittest -v trial/test_read_trial.py
```

Coverage includes UTF-8 boundaries, path/symlink escape, `.git` and NUL-binary
exclusion, search/result cuts, turn/time/token limits, commentary continuation,
closed tools, HTTP/timeout/connection retries, malformed/fenced reports, match
accounting, fresh repeats, transcripts, sorting, and schema validation.
