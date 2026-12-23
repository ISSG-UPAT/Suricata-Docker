# Suricata Docker Image

## Description of the SAND5G Project

5G -and beyond- networks provide a strong foundation for EU's digital transformation and are becoming one of the Union's key assets to compete in the global market.

Securing 5G networks and the services running on top of them requires high quality technical security solutions and also strong collaboration at the operational level.

https://sand5g-project.eu

<img src="https://sand5g-project.eu/wp-content/uploads/2024/06/SAND5G-logo-600x137.png" alt="SAND5G" width="300" height="68">

## What it is

A Docker image for [Suricata](https://suricata.io) (built from the upstream source release, default `8.0.2`) with an entrypoint and rulesets for monitoring a 5G core (Open5GS-style) inline through NFQUEUE.

It uses the same `IDS_MODE` contract as the sibling [Snort-Docker-SAND5G](https://github.com/ISSG-UPAT/Snort-Docker-SAND5G) image, so you can swap engines on the same interface by changing which container runs.

## Quick start

```bash
make build build-modified     # build the image (compiles Suricata, takes a while)
make test                     # suricata -T on every ruleset

IDS_MODE=n3 docker compose up -d
docker compose logs -f
```

Alerts are written to `volumes/alerts/` (`eve.json`, stats records included).

The container runs with `network_mode: host` and `privileged: true`, and inserts iptables NFQUEUE rules on the host. Only run it on machines you are allowed to inspect traffic on.

## IDS_MODE

`IDS_MODE` selects which 5G interface is monitored. It controls which iptables NFQUEUE rules the entrypoint inserts and which rules file is loaded (`volumes/custom/${IDS_MODE}.rules`).

| Mode     | Protocol    | Port  | Default interface              | Description                  |
| -------- | ----------- | ----- | ------------------------------ | ---------------------------- |
| `n2`     | SCTP        | 38412 | `N2_IF=lo`                     | NGAP: AMF ↔ gNB              |
| `n3`     | UDP         | 2152  | `N3_IF=ens3`, `TUN_IF=ogstun`  | GTP-U: gNB ↔ UPF + ogstun    |
| `n4`     | UDP         | 8805  | `N4_IF=lo`                     | PFCP: SMF ↔ UPF              |
| `sbi`    | TCP         | 7777  | `SBI_IF=lo`                    | HTTP/2: inter-NF SBI         |
| `custom` | —           | —     | —                              | Your own rules via `RULE_IN` / `RULE_OUT` |

The entrypoint picks the iptables chains from the interface name: `lo` uses INPUT/OUTPUT, `br-*` (Docker bridges) uses OUTPUT/INPUT plus FORWARD, and anything else uses FORWARD. It removes every rule it added on exit or on SIGTERM/SIGINT/SIGHUP.

## Variables

| Variable          | Default                                   | Description                                   |
| ----------------- | ----------------------------------------- | --------------------------------------------- |
| `IDS_MODE`        | `n3` (compose)                            | Interface/ruleset to activate                 |
| `IDS_QUEUE`       | `1`                                       | NFQUEUE number                                |
| `IDS_RULES_FILE`  | `/home/suricaty/custom/${IDS_MODE}.rules` | Explicit rules file, overrides the mode       |
| `IDS_CONF_FILE`   | `/home/suricaty/custom/suricata.yaml`     | Suricata configuration                        |
| `IDS_VERBOSE`     | `1`                                       | Informational                                 |
| `IDS_DAQ_MODE`    | `nfq`                                     | `nfq` (inline), `afpacket`, or `pcap`         |
| `N2_IF` / `N2_PORT` | `lo` / `38412`                          | N2 interface and port                         |
| `N3_IF` / `N3_PORT` | `ens3` / `2152`                         | N3 interface and port                         |
| `TUN_IF`          | `ogstun`                                  | Tunnel interface for inner packets            |
| `N4_IF` / `N4_PORT` | `lo` / `8805`                           | N4 interface and port                         |
| `SBI_IF` / `SBI_PORT` | `lo` / `7777`                         | SBI interface and port                        |
| `RULE_IN` / `RULE_OUT` | *(unset)*                            | Custom mode: full iptables arguments          |
| `CHAIN_IN` / `CHAIN_OUT` | `INPUT` / `OUTPUT`                 | Custom mode: chains                           |
| `IDS_KUBERNETES_POD_NETWORK` | `false`                        | `true` to match ports on FORWARD/INPUT/OUTPUT for pod networks |
| `SURICATA_IMAGE`  | `suricata-docker-sand5g-modified:latest`  | Image used by `docker compose`                |

## Rulesets

All rules are single-line. Only the file for the active mode is loaded (`-S`), so the SID ranges of `5g.rules` and `sbi.rules` overlap on purpose; do not load both.

| File                      | Rules | SIDs              | Content                                                      |
| ------------------------- | ----- | ----------------- | ------------------------------------------------------------ |
| `volumes/custom/n2.rules` | 9     | 9100001–9100009   | SCTP chunk floods and anomalies on NGAP                      |
| `volumes/custom/n3.rules` | 21    | 9300001–9300024   | GTP-U header anomalies and floods; inner-packet DNS/HTTP/scan rules for UEs in `10.45.0.0/16` |
| `volumes/custom/n4.rules` | 11    | 9200001–9200011   | PFCP heartbeat/session floods and malformed messages         |
| `volumes/custom/sbi.rules`| 13    | 9500001–9500013   | NF API scanning, auth probing, path traversal                |
| `volumes/custom/5g.rules` | 20    | 9500001–9500020   | General attack signatures (scans, tunnelling, web attacks) for a mixed host |

Two rules in `n3.rules` use `drop` (EICAR in an HTTP response, and a UE SYN scan), so they block traffic in `nfq` mode. Change them to `alert` if you only want detection.

`HOME_NET` in `suricata.yaml` is `[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,10.45.0.0/16]`. Edit it to match your deployment. Per-signature thresholds live in the rules; `threshold.config` is intentionally empty and is there so Suricata does not warn at startup.

### Reloading rules

`volumes/custom` is bind-mounted, so you can edit rules without rebuilding. Reload them without restarting:

```bash
docker compose exec suricata suricatasc -c reload-rules
```

(or send `SIGUSR2` to the Suricata process.)

### N2 / SCTP caveat

Suricata's NFQUEUE path does not request GSO handling, so the kernel can corrupt the SCTP CRC32c checksum of queued packets and the peer silently drops them. When using `IDS_MODE=n2`, disable SCTP checksum offload on the two SCTP endpoints (for example `ethtool -K <if> tx-checksum-sctp off`).

## Optional file agent

`docker compose --profile fileagent up -d` also starts [`issgupat/fileagent-docker-sand5g`](https://github.com/ISSG-UPAT/FileAgent-Docker-SAND5G), which serves the active rules file over HTTP on `0.0.0.0:8000` so it can be edited remotely. It is off by default; only enable it on a trusted network.

## Building

| Target                | Description                                                    |
| --------------------- | -------------------------------------------------------------- |
| `make build`          | Build the base image from the Suricata source release          |
| `make build-modified` | Layer the current `volumes/` scripts and rules on top (fast)   |
| `make test`           | Run `suricata -T` against every ruleset                        |
| `make up` / `down` / `logs` | docker compose helpers                                   |
| `make push`           | Tag and push the base image to Docker Hub                      |

`IMAGE_TAG` sets the Suricata version (default `8.0.2`).

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file.

`volumes/custom/suricata.yaml` is derived from the default configuration shipped with Suricata, which is licensed under the GPLv2. Suricata itself is built from the upstream source release.
