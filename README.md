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

```
suricata/                Suricata 7 — IDS/IPS, EVE JSON output
  suricata.yaml          zone address groups mirroring the firewall's zones
  rules/segmentation.rules   policy-derived detections
  rules/exfil.rules          volumetric and beaconing detections
zeek/site/local.zeek     Zeek 6 — protocol logging, conn/dns/ssl/notice
flow/                    softflowd -> nfcapd; NetFlow v9 / IPFIX capture
detections/              one markdown write-up per detection: trigger, evidence, tuning
```

## Run it

```bash
make up                       # suricata + zeek + flow collector on $SPAN_IFACE
make replay PCAP=pcap/x.pcap  # or offline against a capture
make alerts                   # tail EVE alerts, human-readable
make flows                    # top talkers by segment, from the flow records
make down
```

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
