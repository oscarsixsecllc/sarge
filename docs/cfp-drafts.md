# CFP Drafts for Randy Hinders

Researched and drafted 2026-09-05. Three talk abstracts ready for submission.
Review opportunities below, pick targets, and submit.

---

## Submission Opportunities

### STILL OPEN

**1. AIDC 2026 (Agentic AI in Defensive Cyber Operations)**
- Workshop co-located with ACSAC 2026
- Date: December 7, 2026, Los Angeles, CA
- Paper deadline: September 25, 2026 (AoE)
- Lightning talk deadline: October 8, 2026
- Format: IEEE double-column, 6-page short paper or lightning talk
- Submit: https://aidc.submit.acsac.org/
- Topics: autonomous agent security, governance frameworks for agentic cyber ops
- Note: academic venue, double-blind review. Lightning talk is the better fit for a practitioner talk. Short position paper could work for the Sarge architecture.

**2. OWASP Cincinnati Chapter (rolling)**
- Monthly-ish meetups, no fixed CFP deadline
- Contact chapter leaders Shlomo Heigh and James Simmons with abstract + bio
- Slack: #chapter-cincinnati on OWASP Slack
- Meetup: https://www.meetup.com/owasp-cincinnati-meetup-group/
- Drive: ~1.5 hours from Dayton. Good local visibility.

**3. OWASP Columbus Chapter (rolling)**
- Rolling speaker submissions
- Submit topic + slide deck (OWASP template) + bio to chapter leaders
- Meetup: https://www.meetup.com/columbus-owasp/
- Drive: ~1.5 hours from Dayton.

**4. Central Ohio ISSA (rolling speaker submissions)**
- Quarterly chapter meetings (next likely November 2026)
- Speaker submission form: https://www.centralohioissa.org/speaker-submission
- Contact: service@coissa.org
- 800+ member org in Columbus. InfoSec Summit in June drew 1,500+.

**5. ISACA Greater Cincinnati / Central Ohio Chapters**
- Global CFPs all closed, but local chapters accept speakers for chapter meetings
- Cincinnati: https://engage.isaca.org/greatercincinnatichapter/home (700+ members)
- Columbus: https://engage.isaca.org/centralohiochapter/home (800+ members)
- Contact chapter boards directly for meeting speaker slots.

### RECENTLY CLOSED (track for 2027)

- **BSides Columbus 2026** (Nov 5-6, Canal Winchester OH) -- CFP closed Aug 31. Watch for 2027 CFP opening ~March 2027.
- **BSides Cleveland 2026** (Sep 26, Case Western) -- CFP closed Aug 22.
- **OWASP Global AppSec US 2026** (Nov 5-6, San Francisco) -- CFP closed June 29.
- **COISSA InfoSec Summit 2026** (June 8-10, Columbus) -- already happened. Watch for 2027 CFP ~Feb 2027.

---

## Talk Abstract #1: NIST 800-53 for Agent Hosts (Technical Deep-Dive)

**Title:** Your AI Agent Has Root. Does Your Host Meet 800-53?

**Target venues:** AIDC 2026 (lightning talk), OWASP Cincinnati/Columbus, Central Ohio ISSA

**Abstract (220 words):**

I run an AI agent on a server. It has shell access. It can install packages, modify configs, restart services. So can yours, probably.

The question nobody asks: what was the security posture of that host before the agent got the keys?

I built Sarge, an open source NIST 800-53 Rev 5 hardening tool for OpenClaw agent hosts. It checks 63 controls across 12 NIST families. Not because compliance is fun, but because every agent-safety failure I've investigated started with a baseline hygiene problem. Weak workspace ACLs let a compromised tool read secrets. Missing audit logs made the wrong action invisible. No antimalware meant a downloaded artifact ran unchecked.

This talk walks through the controls that matter most for agent hosts and why they're different from traditional server hardening. I'll cover workspace isolation, audit hooks for autonomous actions, drift detection (catching when an agent changes something it shouldn't), and the rollback path when things go sideways.

I'll demo a live gap analysis on an unhardened Ubuntu host running OpenClaw, then show what changes and what the report looks like after hardening. Real terminal output, no slides-only hand-waving.

You'll leave with a checklist you can run against your own agent hosts on Monday morning. Everything is Apache 2.0 licensed.

---

## Talk Abstract #2: Securing Autonomous AI Agents (Broader Audience)

**Title:** Agents Break Things. Here's How to Build the Safety Net.

**Target venues:** OWASP Cincinnati/Columbus, Central Ohio ISSA, ISACA chapters, BSides Columbus 2027

**Abstract (235 words):**

AI agents are getting shell access, API keys, and admin credentials. They're writing code, deploying infrastructure, managing cloud resources. The security model for all of this is basically "hope the prompt is good enough."

That's not a security model. That's a wish.

I've spent the past year building agent-safety controls for OpenClaw, an open source AI agent runtime. The problem isn't hypothetical. Agents with tool access make wrong calls. They escalate privileges they shouldn't have. They modify production configs based on stale context. And when they do, the blast radius depends entirely on what controls were in place before the agent started.

This talk covers what I've learned about securing agent hosts in practice. Not the theoretical red-team scenarios. The boring, unglamorous stuff that actually prevents incidents.

I'll walk through three layers: pre-flight checks (is this host ready for autonomous action?), runtime guardrails (workspace ACLs, tool-gating, audit trails), and recovery (drift detection and rollback when the agent makes the wrong call).

The framework maps to NIST 800-53, so if your org already does compliance work, you're not starting from zero. If you don't do compliance work, you'll get a prioritized list of what to implement first.

No vendor pitch. I'll share the open source tools and reference configs. You bring your own threat model. We'll compare notes.

---

## Talk Abstract #3: Building an Open Source Hardening Tool (OSS / Builder Talk)

**Title:** 63 Controls, 12 NIST Families, Zero Budget: Building Sarge

**Target venues:** OWASP Cincinnati/Columbus (project demo format), BSides Columbus 2027, AIDC 2026 (position paper)

**Abstract (240 words):**

Sarge started as a bash script that checked if my firewall was on. Now it covers 63 NIST 800-53 Rev 5 controls across 12 control families, runs on Ubuntu and macOS, and includes drift detection, automated hardening, and an agent-safety overlay for AI runtimes.

I built it because I needed it. I run OpenClaw on a server that processes real data. I wanted to know if the host was configured correctly, and I wanted a record of that assessment I could hand to an auditor. Nothing open source did exactly this for AI agent hosts.

This talk is about the build, not the product. I'll cover the decisions that worked: mapping every check to a specific 800-53 control ID from day one, making hardening scripts idempotent so they're safe to re-run, building the assessment as pure bash with no dependencies so it runs anywhere.

I'll also cover the decisions that didn't work: the control-count inflation problem (when your README says 47 but your code says 63, who's lying?), the systemd-in-Docker testing trap (you can't test service hardening in a container without privileged mode and cgroup hacks), and why drift detection is harder than it sounds.

If you're thinking about building compliance tooling, or contributing hardening checks upstream to an open source project, I'll save you some wrong turns. All code is Apache 2.0 at github.com/oscarsixsecllc/sarge.

---

## Recommended Next Steps

1. **Immediate (by Sept 20):** Submit Talk #1 or #3 as a lightning talk to AIDC 2026 (deadline Oct 8). Position paper option also available (deadline Sept 25) but requires IEEE formatting.
2. **This month:** Email OWASP Cincinnati chapter leaders (Shlomo Heigh, James Simmons) with Talk #2 abstract + Randy's bio. Low friction, local audience, good rehearsal venue.
3. **October:** Submit speaker interest to Central Ohio ISSA for their next quarterly meeting (likely November). Talk #2 is the best fit for their audience mix.
4. **Watch list:** BSides Columbus 2027 CFP (expect March 2027 opening). COISSA InfoSec Summit 2027 CFP (expect Feb 2027). OWASP Global AppSec US 2027 (expect April 2027 opening).
