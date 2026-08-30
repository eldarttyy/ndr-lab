# 0002 — Building automation segment deviation

**Rules:** Suricata sid 9000020, 9000021, 9000022; Zeek notice `Segmentation::OT_Unexpected_Peer`
**Segment:** OT/BAS VLAN (10.20.50.0/24)

## Threat model

Building automation is the softest surface on any network that has one. The
controllers are old, rarely patched, often unauthenticated by protocol design
(Modbus and BACnet have no authentication at all), and they are physically
reachable in mechanical rooms that are not treated as secure spaces. They are
also the most *predictable* devices on the network: a controller talks to one
supervisory host, on a schedule, for years.

That predictability is the defence. Baselining an OT segment is tractable in a
way that baselining a user segment never is, so the detections are behavioural
rather than signature-based:

1. controller talks to a peer that is not the supervisor (9000020)
2. anything external reaches an OT control port — 502/Modbus, 47808/BACnet,
   20000/DNP3, 4911 (9000021)
3. remote administration into the segment from anything but the jump host (9000022)

Suricata's `modbus`, `dnp3` and `enip` parsers are enabled in `suricata.yaml`;
they are off in the stock configuration, which is why most deployments watching
an OT segment are only seeing TCP.

## What it fired on

| Date | Source | Destination | Verdict |
| --- | --- | --- | --- |

## Note

The OT addressing in this lab is modelled on a real topology shape — a field
controller on a facilities automation subnet reporting to a supervisory host,
with downstream sensors behind it — not copied from one.
