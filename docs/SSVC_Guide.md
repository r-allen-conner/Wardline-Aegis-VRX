# SSVC guide for analysts

SSVC (Stakeholder-Specific Vulnerability Categorization) turns four answers into one of four decisions.
Wardline Aegis VRX uses the CISA Coordinator decision table, version 2.0.3.

## Make a decision
1. Open **Analysis > SSVC** and choose a tracked CVE.
2. Click **Suggest answers**. Read where each suggestion came from.
3. Check all four answers and change any that are wrong for your environment.
4. Click **Get decision**, write your reason, then **Save**.

## The four questions
| Question | Answers | What to look for |
| --- | --- | --- |
| Exploitation | None, Public PoC, Active | KEV listing or reliable reports of attacks means Active |
| Automatable | No, Yes | Can an attacker reliably automate the steps from finding targets to exploiting them? |
| Technical impact | Partial, Total | Total means full control, or all information exposed |
| Mission and well-being | Low, Medium, High | How much essential functions and public safety depend on the affected system |

## The decisions
| Decision | Meaning |
| --- | --- |
| Track | No action needed now. Watch it and fix in normal update timelines. |
| Track* | Watch closely for changes. Fix in normal update timelines. |
| Attend | Raise to a supervisor. Fix sooner than normal. |
| Act | Raise to leadership and agree a response. Fix as soon as possible. |

## Writing a good reason
Say what you checked and why: the source for exploitation, which assets are affected,
and any answer where you disagreed with the suggestion.

## Where suggestions come from
- **KEV** and **CISA's published SSVC data** (dated, and may be out of date).
- **Mission** comes from the setting on assets with open findings (admins set it at SSVC > Mission impact per asset).
  Possible asset matches without a finding are not counted.

## History
Every saved decision is kept. A new decision does not overwrite an old one. Save a new one when facts change.

## Finding and tidying decisions
Search by CVE, or filter by decision and date. Admins can **Archive** a CVE to hide it from the list.
Its history is kept, its badges elsewhere do not change, and a new decision brings it back.

## AI second opinion
After **Get decision**, you can ask the AI to answer three of the questions on its own and compare.
It receives only public CVE data and never saves anything. Check differences against a source.

## Reference
https://www.cisa.gov/ssvc
