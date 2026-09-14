# 0004 — Detections compiled from the firewall policy, and what compiling found

**Rules:** Suricata sid 9100000–9199999 (`suricata/rules/fwpolicy.rules`);
Zeek notices `FwPolicy::Violation`, `FwPolicy::Unmatched`, `FwPolicy::Unattributed`
(`zeek/site/fwpolicy.zeek`)
**Source:** `../FirewallPolicyAsCode/policy/`, via `make policy`
**Segment:** all of them — this is the whole rule base, not one segment

## What changed

Until this entry, `segmentation.rules` was written by hand *from* the policy:
someone read `10-camera.yaml`, decided what its negation looked like on the
wire, and typed a signature. That is the step this lab's thesis says should not
exist. If the policy is the source of truth, the detection is a function of it.

`fwpolicy detections` is that function. Two outputs:

* **Suricata** — one positive signature per blocking rule. Address groups are
  generated from `zones.yaml` `networks:` and `objects.yaml`, so a renumbered
  VLAN changes one YAML line and `make policy` rewrites every signature that
  referenced it. SIDs hash from the rule name, not its position, so this file's
  tuning history keeps pointing at the right alert after a reorder.
* **Zeek** — the policy itself as a rule vector plus a first-match evaluator
  on `new_connection`. This is the half Suricata cannot do: a signature is a
  positive match, and "anything the allow-list omits" is not a positive match.
  Zeek walks the allow-list in order and names the rule each flow fell to,
  including `default-deny`. It also writes `fwpolicy_hits.log`, a per-rule hit
  count — the first honest measure of which *allow* rules are actually used.

`fwpolicy conform conn.log` runs the same evaluation offline and prints a
review: violations by rule, rule coverage, and a zone matrix. `make replay` now
ends with it.

## Verification

`make replay PCAP=pcap/demo.pcap`, 2026-09-11, Suricata 7.0 + Zeek 6.2:

```
notice.log
  FwPolicy::Violation  camera-block-lateral:      camera:10.20.10.55 -> administrative:10.20.30.14:445/tcp
  FwPolicy::Violation  camera-block-egress:       camera:10.20.10.55 -> untrust:8.8.8.8:443/tcp
  FwPolicy::Violation  default-deny:              untrust:203.0.113.9 -> camera:10.20.10.55:80/tcp
  FwPolicy::Violation  residential-block-lateral: residential:10.20.20.31 -> core:10.20.40.20:445/tcp
  FwPolicy::Violation  default-deny:              untrust:10.20.50.12 -> core:10.20.40.10:80/tcp
  FwPolicy::Violation  default-deny:              untrust:203.0.113.9 -> untrust:10.20.50.12:502/tcp
  FwPolicy::Violation  default-deny:              administrative:10.20.30.14 -> untrust:198.51.100.7:23/tcp

eve.json (compiled sids only)
  9138090  camera-block-lateral
  9155690  camera-block-egress
  9147380  residential-block-lateral
```

The permitted RTSP path (`10.20.10.55 -> 10.20.40.10:554`) is silent in both.
The Python evaluator in `fwpolicy conform` reaches the identical verdict on
every flow, and `FirewallPolicyAsCode/tests/test_conform.py` pins that
agreement against the recorded Zeek output.

## What compiling found

Three things the hand-written rule set had been hiding, all visible in the
first run:

1. **The OT segment is not in the policy.** `10.20.50.0/24` has three
   hand-written signatures (9000020–9000022) and an address group, and no
   zone, object, or rule in `fwpolicy`. The evaluator therefore classifies
   every OT address as `untrust` — the residual — and the two OT flows in the
   demo land on `default-deny` with the wrong zone name attached. The
   detections existed; the intent they were derived from was never written
   down where the firewall could enforce it.

2. **Suricata and Zeek now disagree about OT, on purpose.** `HOME_NET` in
   `suricata.yaml` is hand-kept to include `$OT_NET`, so the hand-written OT
   rules keep working; the compiled Zeek evaluator has no such override. Until
   an `ot` zone exists in the policy, `residential -> 10.20.50.12:3389` is a
   *permitted* flow to Zeek (it matches `residential-internet`, because OT is
   "outside") and an alert to Suricata (9000022). One of those is wrong, and
   the fix is not in either sensor — it is a policy change request.

3. **Nine of ten allow rules have never matched.** On the demo capture that is
   trivially because the capture is nine SYNs. On the live span it is the
   number to watch: an allow rule with zero hits across a review period is a
   candidate for retirement, and until now nothing counted.

## Seen on the live span

| Date | Rule | Flows | Note |
| --- | --- | --- | --- |

## Tuning

- Compiled signatures carry `threshold: type limit, track by_src, count 1,
  seconds 300`, matching what 0001 arrived at by hand.
- Any rule that is `any -> any` on every dimension is skipped by the Suricata
  renderer (it would alert on all traffic) and left to Zeek. The rules file
  header names what was skipped.

## Open

- Add the `ot` zone, `host-ot-supervisor`, `host-ot-jump` and the three OT
  rules to `fwpolicy`, then delete 9000020–9000022 from `segmentation.rules`
  and let `make policy` own them. That closes finding 1 and 2 together.
- Retire the remaining hand-written camera/residential sids (9000001–9000010)
  once one full review period of live-span data shows the compiled ones fire
  on the same flows. Keep the tuning history in 0001 either way.
