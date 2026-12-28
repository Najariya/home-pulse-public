# Home Pulse

**Self-hosted home network monitor, visual hardware topology map, and AdGuard Home DNS shield — designed with a calm Hardware OLED Pixel interface.**

- **Live Project Page:** [najariya.github.io/home-pulse-public](https://najariya.github.io/home-pulse-public/)
- **Subscribeable AdGuard Blocklist:** [`lists/custom-blocklist.txt`](https://raw.githubusercontent.com/Najariya/home-pulse-public/main/lists/custom-blocklist.txt)
- **Write-up & Architecture Story:** [naveenagrawal.in/labs/home-security](https://naveenagrawal.in/labs/home-security)

![Home Pulse OLED Cockpit](docs/assets/home-oled-cockpit.png)

## Why Home Pulse?

Most home routers tell you almost nothing about what is actually on your network — whether an always-on camera went offline, which devices are phoning home to ad/tracker servers, or whether your DNS filter is quietly blocking threats or doing nothing at all.

Home Pulse runs privately on an always-on Mac or Linux mini-PC in your home (with lightweight outbound site probes for additional homes, e.g. parents' houses), and pairs directly with **AdGuard Home** and **HaGeZi Multi LIGHT (~100,900 rules)**:

- **Tesla-Style Hardware OLED Cockpit:** Instant at-a-glance status for homes online, core always-on infrastructure, 24h DNS shield stops, and an honest Shield Score — without noisy alerts hijacking the screen.
- **Live Visual Network Map & Topology Tree:** Always-open hierarchical hardware map (`Internet / WAN -> ONT -> Router / Mesh -> Switch -> Cameras / Servers`) showing real cable, PoE, and Wi-Fi links.
- **Complete Scrollable DNS Explorer & 15-Day Effectiveness:** Inspect every resolved, allowed, and blocked domain (no 12-row cap), filter by device, export CSV, and track 15-day blocking effectiveness so you know DNS protection is actually working.
- **HaGeZi Multi LIGHT (100,900+ Rules) Browser & Instant Domain Checker:** Search the full HaGeZi list locally, test any domain in milliseconds, add custom block/allow rules synced cleanly into AdGuard Home (preserving your hand-made AdGuard rules), and toggle Level 1 / Level 2 / Pause 15m directly from the OLED console.
- **Privacy-First Family Read-Only View:** Optional second port (`--read-only`) lets family members check whether internet and cameras are up while returning `HTTP 403` on all DNS traffic endpoints and hiding personal browsing metadata.
- **Zero Cloud Lock-In:** SQLite WAL database, strict Content-Security-Policy, zero third-party web fonts, zero tracking, and an offline-safe synthetic `--mode demo` for testing.

## Screenshots (100% Synthetic Demo Data)

| Devices OLED Fleet Telemetry | AdGuard DNS OLED Console & HaGeZi Browser |
|---|---|
| ![Devices OLED Fleet](docs/assets/devices-oled-fleet.png) | ![AdGuard DNS Explorer](docs/assets/dns-oled-explorer.png) |

## Quick Start (Try the Interactive Demo in 30 Seconds)

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Najariya/home-pulse-public.git
cd home-pulse-public
uv sync
uv run home-pulse run --mode demo --host 127.0.0.1 --port 8790
```

Open `http://127.0.0.1:8790` in your browser. Everything in `--mode demo` is 100% synthetic and resets cleanly.

## Running Live + AdGuard Home

1. Start the hub in live mode:
   ```bash
   uv run home-pulse run --mode live --host 127.0.0.1 --port 8790
   ```
2. Optional: start a read-only family view on a second port:
   ```bash
   uv run home-pulse run --mode live --read-only --host 127.0.0.1 --port 8791
   ```
3. Add a home in **DNS & Updates -> Homes**, create a probe token, and run the outbound site probe inside that LAN (with optional loopback AdGuard Home integration):
   ```bash
   export HOME_PULSE_TOKEN='your-probe-token'
   uv run home-pulse probe --hub http://127.0.0.1:8790 --adguard-url http://127.0.0.1:3000
   ```
4. Check database & environment health anytime:
   ```bash
   uv run home-pulse doctor --mode live
   ```

## Subscribe to Our Curated AdGuard Blocklist

In **AdGuard Home** -> **Filters** -> **DNS blocklists** -> **Add blocklist** -> **Add a custom list**, paste:

```text
https://raw.githubusercontent.com/Najariya/home-pulse-public/main/lists/custom-blocklist.txt
```

Pair it with **HaGeZi's Multi LIGHT** (`https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt`) for strong ad/tracker/malware blocking with virtually zero breakage on banking, UPI, or streaming apps.

## Running Tests

```bash
uv run ruff check .
uv run pytest -q
```

## License

[MIT](LICENSE)
