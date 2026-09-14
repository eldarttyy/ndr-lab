# ndr-lab — network detection for a segmented network

**Homelab.** Runs on a mirror/SPAN port off an OPNsense box on a home network.
No production traffic, no employer data. Written down that way here so it is
never mistaken for operational experience.

The thesis is the interesting part: this lab is the **other half of
[fwpolicy](../FirewallPolicyAsCode)**. That repo declares what the network is
permitted to do. This one observes what it actually did.

> A firewall rule is an intention. A flow record is a fact.
> Every segmentation boundary worth writing is worth alerting on when it is crossed.

So the detections here are not generic malware signatures — those come from ET
Open and are fine. The ones that carry the argument are **derived from the
segmentation policy**: the camera VLAN is permitted to reach exactly one host on
exactly two services, therefore *any* other flow sourced from the camera VLAN is,
by construction, either a policy failure or an intrusion. That is a detection you
can only write if you know the policy — and it is close to false-positive-free,
which is the whole difficulty with NDR.

As of `detections/0004` that derivation is no longer done by hand. `make policy`
compiles the fwpolicy rule base into `suricata/rules/fwpolicy.rules` and
`zeek/site/fwpolicy.zeek`; the Zeek half evaluates the *entire* policy per
connection, so it can say which allow rule a flow matched or that it fell
through to the default deny. `make conform` scores a `conn.log` against the
policy and reports which allow rules nothing has used. The first compile found
a segment the sensors watched that the policy did not govern — see 0004.

```
suricata/                Suricata 7 — IDS/IPS, EVE JSON output
  suricata.yaml          zone address groups: generated block + hand-kept OT block
  rules/fwpolicy.rules       GENERATED from ../FirewallPolicyAsCode by `make policy`
  rules/segmentation.rules   hand-written: OT segment, legacy sids
  rules/exfil.rules          volumetric and beaconing detections
zeek/site/local.zeek     Zeek 6 — protocol logging, conn/dns/ssl/notice
zeek/site/fwpolicy.zeek  GENERATED — the whole policy as a first-match evaluator
flow/                    softflowd -> nfcapd; NetFlow v9 / IPFIX capture
detections/              one markdown write-up per detection: trigger, evidence, tuning
```

## Run it

```bash
make policy                   # recompile detections from ../FirewallPolicyAsCode
make up                       # suricata + zeek + flow collector on $SPAN_IFACE
make replay PCAP=pcap/x.pcap  # or offline against a capture; ends with `make conform`
make alerts                   # tail EVE alerts, human-readable
make notices                  # zeek notices, including FwPolicy::Violation
make conform                  # score logs/zeek/conn.log against the policy
make flows                    # top talkers by segment, from the flow records
make down
```

`make policy` needs `fwpolicy` on PATH (`pip install -e ../FirewallPolicyAsCode`).

`SPAN_IFACE` defaults to the mirror interface; set it in `.env`.

## Why flow records and not only signatures

Signatures answer "did I see this known thing." Flow records answer questions a
signature cannot: which host talked to something it has never talked to before,
which session ran long and low and steady, which segment's egress volume changed
shape overnight. Both matter, and the flow half is what survives encryption —
you lose the payload, you keep who / when / how much / how often.

## Tuning log

Every detection under `detections/` records what it fired on, what it fired on
that it should not have, and what was changed. An untuned rule that alerts on
everything is indistinguishable from no rule at all, so the tuning history is
part of the artifact rather than an embarrassment to hide.
