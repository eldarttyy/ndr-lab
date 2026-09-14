# ndr-lab
SHELL := /bin/bash
-include .env
export

SPAN_IFACE ?= enp3s0
PCAP ?=
POLICY ?= ../FirewallPolicyAsCode/policy

.PHONY: up down demo replay alerts flows notices rules-test tune policy conform

up:                     ## start suricata, zeek and the flow pipeline on the span
	docker compose up -d
	@echo "watching $(SPAN_IFACE) — 'make alerts' to follow detections"

down:
	docker compose down

policy:                 ## recompile detections from the firewall policy
	fwpolicy --policy $(POLICY) detections --format suricata -o suricata/rules/fwpolicy.rules
	fwpolicy --policy $(POLICY) detections --format zeek -o zeek/site/fwpolicy.zeek
	@echo "address groups: fwpolicy --policy $(POLICY) detections --format suricata-vars"

conform:                ## score the last zeek conn.log against the policy
	fwpolicy --policy $(POLICY) conform logs/zeek/conn.log

demo:                   ## generate a capture that exercises every rule, then replay it
	@python3 tools/gen_demo_pcap.py pcap/demo.pcap
	@mkdir -p logs/suricata
	@docker run --rm \
		-v $(PWD)/suricata/suricata.yaml:/etc/suricata/suricata.yaml:ro \
		-v $(PWD)/suricata/rules:/etc/suricata/rules:ro \
		-v $(PWD)/logs/suricata:/var/log/suricata \
		-v $(PWD)/pcap:/pcap:ro jasonish/suricata:7.0 \
		-c /etc/suricata/suricata.yaml -l /var/log/suricata -r /pcap/demo.pcap >/dev/null 2>&1
	@$(MAKE) --no-print-directory alerts

replay:                 ## run the full stack offline against a capture
ifeq ($(PCAP),)
	$(error set PCAP=path/to/file.pcap)
endif
	@mkdir -p logs/suricata logs/zeek
	docker run --rm -v $(PWD):/w -w /w \
		-v $(PWD)/suricata/rules:/etc/suricata/rules:ro jasonish/suricata:7.0 \
		-c /w/suricata/suricata.yaml -l /w/logs/suricata -r /w/$(PCAP)
	docker run --rm -v $(PWD):/w -w /w/logs/zeek zeek/zeek:6.2 \
		zeek -C -r /w/$(PCAP) /w/zeek/site/local.zeek
	@$(MAKE) --no-print-directory conform

rules-test:             ## syntax-check the local rules without running live
	docker run --rm \
		-v $(PWD)/suricata/suricata.yaml:/etc/suricata/suricata.yaml:ro \
		-v $(PWD)/suricata/rules:/etc/suricata/rules:ro jasonish/suricata:7.0 \
		-c /etc/suricata/suricata.yaml -T -v

alerts:                 ## detections, newest last, one line each
	@jq -r 'select(.event_type=="alert") | "\(.timestamp[0:19])  \(.alert.signature_id)  \(.src_ip):\(.src_port) -> \(.dest_ip):\(.dest_port)  \(.alert.signature)"' logs/suricata/eve.json

notices:                ## zeek notices
	@jq -r '"\(.ts)  \(.note)  \(.msg)"' logs/zeek/notice.log 2>/dev/null

flows:                  ## top talkers by volume, from the flow records
	@docker run --rm -v $(PWD)/logs/flows:/flows alpine:3.20 \
	  sh -c "apk add -q --no-cache nfdump && \
	         nfdump -R /flows -s srcip/bytes -n 20 -o extended"

tune:                   ## alert counts by signature — the input to tuning
	@jq -r 'select(.event_type=="alert") | .alert.signature' logs/suricata/eve.json \
	  | sort | uniq -c | sort -rn
