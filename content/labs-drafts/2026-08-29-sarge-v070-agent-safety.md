---
slug: sarge-v070-agent-safety
date: 2026-08-29
status: draft
product: sarge
target: blog.oscarsixsecurityllc.com
---

# Sarge v0.7.0: 68 checks, 11 purpose-built for AI agent hosts

I shipped Sarge v0.7.0 today. The headline is a new control family called AS (Agent Safety), and it changes what Sarge is for.

Sarge started as a NIST 800-53 hardening overlay for OpenClaw. It still does that. 68 checks across 7 control groups, covering access control, audit, configuration management, identification, system protection, integrity, and now agent safety. But the AS family is the part nobody else is doing.

## What AS actually checks

The 11 new checks verify the primitives that make an AI agent host safe to operate. Not safe in the abstract. Safe in the "this agent has shell access and is about to make changes to your system" sense.

Here is what AS covers:

- **Tool-gate hooks** (AS-1, AS-2). Is the tool-gate installed? Is it actually wired into the agent runtime? Is it enforcing or just logging? A hook file sitting on disk that nobody references does nothing.
- **Decisions ledger** (AS-3). Every tool-gate decision gets logged. AS-3 checks the ledger exists, has the right permissions (600), and was written to in the last 7 days. A stale ledger means the hook stopped firing.
- **Digest cron** (AS-4). Shadow mode is useless if nobody reads the output. This verifies the daily summary cron is registered.
- **Integrity** (AS-5). Compares the deployed gate_common.py against the upstream reference. Catches tampering or accidental drift in the path-sensitivity logic.
- **Workspace attestations** (AS-6). Checks that workspace canon (SOUL.md, AGENTS.md, USER.md) has been attested within 30 days. Stale attestations mean drift detection is working against an outdated baseline.
- **Skill-workshop review gate** (AS-7). Verifies the review-gated ingestion path for new skills is present. Without it, skills bypass human review.
- **Cron-trust registration** (AS-8). Every cron job that touches the agent runtime needs a CRON_JOB_NAME marker and a matching trust entry. Without it, tool-gate treats the job as untrusted and blocks it.

Every AS check maps back to real NIST 800-53 Rev 5 controls (AC-3, AC-6, AU-2, AU-9, CM-2, CM-5, CM-6, CM-7, SI-4, SI-7). This is not a made-up framework. It is an overlay that groups agent-relevant controls so you see your agent-safety posture in one block instead of scattered across six families.

## Why this matters

If you run AI agents with shell access, your hardening baseline needs to cover what the agent can do, not just what the OS exposes. That is a different threat model than "patch your kernel." Sarge v0.7.0 is the first open-source tool I know of that treats agent-safety as a first-class control family.

Repo: [github.com/oscarsixsecllc/sarge](https://github.com/oscarsixsecllc/sarge)

Run `./assessment/assess.sh` and see where you stand.
