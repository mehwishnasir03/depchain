# AI explanations (evidence-grounded)

DepChain can ask a language model to explain its top findings in plain English
for node operators. The model explains scores; it never sets or changes them.

## How it works

1. `POST /scans/{scan_id}/explanations?top=5` picks the highest-scored findings
   (one per dependency version and advisory, unscored findings skipped).
2. For each finding, `app/ai/facts.py` turns the stored values into citable
   facts with ids such as `F12.score`, `F12.role`, `F12.kev`. Unknowns are
   stated as unknown (for example "no role zone reaches this library; neutral
   context 0.5, not 0").
3. `app/ai/prompt.py` sends only those facts, with strict rules, to an
   OpenAI-compatible chat-completions endpoint (`app/ai/llm_client.py`).
4. `app/ai/verify.py` accepts a note only if it is valid JSON, cites at least
   one fact, cites only facts of this finding, and every number in the note
   appears in a fact it cites. Anything else is rejected with a reason.
5. Every attempt is stored in `ai_explanations` with the facts sent, the
   model, the prompt version and a SHA-256 of the exact input. Only accepted
   notes are shown; rejected and failed attempts are kept for audit.

`GET /scans/{scan_id}/explanations` returns the stored notes. Running POST
again replaces the scan's previous notes.

## Setup

Set these in `.env` (all three are required; the feature is off otherwise and
POST answers 503):

```
LLM_BASE_URL=   # base URL ending before /chat/completions
LLM_API_KEY=
LLM_MODEL=
```

Huawei Cloud ModelArts Studio (MaaS) provides an OpenAI-compatible endpoint;
copy the base URL, API key and model name from its console. If a model rejects
the `response_format` parameter, set `LLM_JSON_MODE=false`.

Apply the new table once: `docker compose exec backend alembic upgrade head`.

## Limits

- The verifier checks numbers and citations, not every word. A note can still
  be worded badly; that is why the facts are stored next to it.
- Notes are only as good as the stored evidence (for example, role weights are
  documented assumptions).

## Live run (December 2026)

Connected to Groq (`LLM_BASE_URL=https://api.groq.com/openai/v1`,
`LLM_MODEL=openai/gpt-oss-120b`, key only in `.env`). First run on Besu 21.10.0's
top 5 findings: 1 accepted, 4 rejected with "numbers not found in its cited
facts: 2021, 44228". The model wrote advisory ids with typographic hyphens
(`CVE‑2021‑44228`, U+2011), so the verifier did not recognise them as ids and
read their digits as numbers. Fixed: text is normalised to ASCII hyphens and
spaces before checking. The verifier also now rejects a note that names an
advisory id which is not among the finding's own facts.

Docker Compose takes `LLM_*` values from the shell before `.env`: after
`set -a; . ./.env`, run `unset LLM_BASE_URL LLM_API_KEY LLM_MODEL` before
`docker compose up -d backend`, or the old values stay in use.
