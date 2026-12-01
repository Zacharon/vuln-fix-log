# Remediation records

Use [the record template](#record-template) to assign a correction, track its status, and document the basis for closure. See the [fictional office example](#fictional-office-example) for a record with evidence still pending.

## Record template

| Field | What to record |
| --- | --- |
| Record ID and description | A stable identifier and a short description of the correction. |
| Owner | The person or role responsible for the next action. If unassigned, identify who will assign it. |
| Status and date | The current [status](#status) and the date it took effect. |
| Next action | The action, responsible person or role, and due date or review date. |
| Closure decision | If closed, name the decision-maker, date, and evidence IDs that support the decision. |

Add entries using the [evidence provenance fields](#evidence-provenance). When ownership or status changes, keep the date, who recorded the change, and the prior and new values. Keep earlier entries when new evidence supersedes them.

## Status

| Status | When to use it |
| --- | --- |
| Open | The owner has a correction to make. |
| In progress | The owner has started the correction. |
| Awaiting evidence | The owner reports the correction and a required observation is pending. |
| Closed | The decision-maker checked the required evidence and recorded the decision. |
| Reopened | New information calls for follow-up on a closed record. |

## Evidence provenance

For each entry, record an evidence ID, the source title or reference, who supplied or observed it, the source or observation date, and the state. Describe what the entry establishes and any gaps. Mark unknown details as `Unknown`.

| State | Meaning |
| --- | --- |
| Observed | The named observer checked the stated item on the recorded date. |
| Reported | The source made a claim and an observation is still pending. |
| Partial | The available evidence covers only part of the stated requirement. Identify the gap. |
| Missing | The expected evidence has yet to be recorded. |
| Unavailable | A source is known and the reviewer could not access it. |
| Stale | The evidence describes an earlier state and needs a fresh check for the current decision. |

## Fictional office example

The roles, dates, and records below are invented.

| Field | Entry |
| --- | --- |
| Record ID and description | OFFICE-014. Replace the outdated room-hours notice on the meeting-room door. |
| Owner | Office coordinator. |
| Status and date | Awaiting evidence, 2026-05-04. |
| Next action | Reception lead checks the posted notice against the approved hours by 2026-05-06. |
| Closure decision | Pending. The office manager will review E-01 and E-02 before recording a decision. |

| Evidence ID | Source reference | Supplied or observed by | Date | State | Coverage |
| --- | --- | --- | --- | --- | --- |
| E-01 | Office coordinator's handoff note | Office coordinator | 2026-05-04 | Reported | The coordinator says they replaced the notice. |
| E-02 | Door notice check | Reception lead (assigned observer) | Unknown | Missing | The check will establish which hours appear on the door. |

On 2026-05-04, the office coordinator changed the status from In progress to Awaiting evidence and recorded E-01.
