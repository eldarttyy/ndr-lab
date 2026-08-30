# 0003 — Long-lived low-rate sessions (beaconing shape)

**Rules:** Suricata sid 9000110, 9000101, 9000120

## What it looks for

Not content — shape. A command-and-control channel that is trying to stay under
a volumetric threshold looks like: a session to an uncommon port, established,
long-lived, low and steady. That description also fits several entirely
legitimate things, which is why this rule is the noisiest in the repo and has
the longest tuning history.

## Tuning log

| Change | Reason |
| --- | --- |
| Excluded 80/443/53 | Encrypted-but-normal traffic drowned everything else. The trade-off is explicit: C2 over 443 will not be caught here, and is left to the flow-record analysis instead of pretended away. |
| `threshold: limit, by_src, 1/3600` | One alert per host per hour. A beacon that runs for a day should be one investigation, not 288. |
| _pending_ | Package repositories and update services still generate periodic long sessions; needs a destination allow-list built from a week of baseline flows rather than guessed. |

## Honest limitation

Signature-based beacon detection is weak. The real answer is periodicity
analysis over flow records — interval variance across a day per destination pair
— which belongs in the flow half of this lab and is not implemented yet. Written
down here because a detection repo that only lists wins is not a tuning log.
