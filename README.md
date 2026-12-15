# DNS Monitor

A small DNS traffic analyzer for live captures, PCAP files, and repeatable
simulations. It turns queries into events, applies detection rules, and writes
reports that can be opened or archived.

![DNS Monitor dashboard](docs/images/dashboard.png)

## What it does

- Captures DNS traffic from an interface, replays a PCAP, or generates a seeded simulation.
- Applies eight rules: suspicious keywords, high-abuse TLDs, DGA entropy, long labels, deep subdomains, TXT tunnelling, query rate, and NXDOMAIN bursts.
- Keeps per-source windows and cooldowns so alerts do not repeat endlessly.
- Writes JSONL, CSV, SQLite, JSON, Markdown, and a self-contained HTML dashboard.
- Sends alerts to the console, a log file, a JSON webhook, or a Slack-compatible webhook.
- Runs without root in simulation mode, which makes the project easy to try.

## Quick start

```bash
git clone https://github.com/mohamedait-abbou/dns-monitor.git
cd dns-monitor
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

python -m dns_monitor run --simulate 600 \
  --html out/report.html \
  --markdown out/report.md
```

Open `out/report.html` in a browser. The simulation produces benign traffic plus
a tunnelling attempt, a DGA-looking domain, a query flood, and an NXDOMAIN burst.

Install the console command if you prefer the shorter form:

```bash
pip install -e .
dns-monitor run --simulate 600 --html out/report.html
```

Live capture needs elevated privileges:

```bash
sudo dns-monitor run -i eth0 \
  --sqlite out/dns.db \
  --jsonl out/events.jsonl \
  --html out/report.html
```

Analyze an existing capture:

```bash
dns-monitor analyze capture.pcap \
  --markdown out/pcap-report.md \
  --csv out/queries.csv
```

## Detection rules

| Rule | Default signal |
|---|---|
| `suspicious_keyword` | Words such as `malware`, `phishing`, `c2`, or `botnet` in a query |
| `suspicious_tld` | High-abuse TLDs such as `.xyz`, `.top`, `.tk`, `.su` |
| `high_entropy` | Shannon entropy ≥ 3.6 in a long label |
| `long_label` | Label longer than 40 characters |
| `deep_subdomain` | More than four subdomain labels |
| `txt_tunnel` | TXT or NULL response larger than 120 bytes |
| `rate_limit` | More than 50 queries from one source in 60 seconds |
| `nxdomain_burst` | More than eight NXDOMAIN responses for one source in 60 seconds |

Thresholds live in [`examples/config.example.yaml`](examples/config.example.yaml).
Configuration precedence is defaults, config file, `DNS_MONITOR_*` environment
variables, then CLI flags. See [`docs/DETECTIONS.md`](docs/DETECTIONS.md) for
false-positive notes.

## Tests and build

```bash
pip install -r requirements-dev.txt
pytest
ruff check src tests
python -m build
```

The suite has 30 tests covering capture, detection, storage, reporting, and the
CLI. GitHub Actions runs the tests, lint, and a package build on each push.

## Docker

```bash
# Simulation: no privileges needed
docker compose -f docker/docker-compose.yml run --rm demo

# Live capture on the host network (Linux)
docker compose -f docker/docker-compose.yml run --rm monitor
```

The live service needs `NET_RAW` and `NET_ADMIN`, and uses host networking.

## Project layout

```text
src/dns_monitor/   CLI, capture, detection, analysis, storage, reporting
tests/             pytest suite
docs/              architecture, detections, usage, screenshots
docker/            image and compose stack
examples/          sample config and PCAP generator
```

## Limitations

- The detection rules are heuristics, not a full IDS. They will produce false positives on unusual but legitimate traffic.
- There is no passive DNS database or GeoIP enrichment yet.
- Live capture has only been tested on Linux.
- The HTML report is static by design; there is no hosted dashboard.

## Licence

MIT. See [`LICENSE`](LICENSE).
