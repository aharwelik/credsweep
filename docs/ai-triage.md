# Optional AI triage

`credsweep`'s core scanner is fully offline and needs no API key. This optional step takes
the scanner's JSON output and asks an LLM to produce a short, plain-English risk summary —
useful for a security review comment or a ticket.

It is **opt-in**: nothing here runs unless you invoke it, and the scanner never phones home.

## Pattern

```bash
# 1) produce machine-readable findings
./credsweep.sh . --format json --no-fail > findings.json

# 2) hand them to your LLM CLI of choice for triage
#    (example uses a generic 'llm' CLI; adapt to your provider)
cat findings.json | llm "You are a security reviewer. Given this credsweep JSON, \
rank the findings by real-world blast radius, suggest a rotation order, and flag any \
that look like test/fixture values. Be concise."
```

## Why triage helps

A raw list of 30 findings doesn't tell you *what to do first*. An LLM pass can:

- Separate likely-real secrets from obvious fixtures/examples.
- Order rotation by blast radius (a live AWS secret key outranks a Slack webhook).
- Draft the rotation checklist for the on-call engineer.

## Privacy note

Send findings to an LLM **only** if your organization permits it. Because `credsweep`
redacts matches by default, the JSON you pipe out contains truncated tokens
(`first4…****…last2`), not full secrets — safe to share for triage. Use `--show-secrets`
only inside trusted, offline workflows.
