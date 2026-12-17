# Cyber Activity Watch

A weekly dashboard of public, quantitative indicators of cyber activity, each
indexed to its 2024 median = 100 and combined into one composite.

**Live page:** https://jamougha.github.io/cyber-activity-watch/

| Component | Source | Weekly measure |
|---|---|---|
| Ransomware | [RansomLook](https://www.ransomlook.io) (CC BY 4.0) and [Ransomware.live](https://www.ransomware.live) | victims named on extortion leak sites |
| Exploited vulnerabilities | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs added to the catalogue |
| Exploit pressure | [FIRST EPSS](https://www.first.org/epss/) | sum of EPSS scores (expected CVEs exploited in 30 days), chain-linked across model releases |
| DDoS | [Cloudflare Radar](https://radar.cloudflare.com) (CC BY-NC 4.0) | network- and application-layer attack volume |
| Crypto hacks | [DefiLlama](https://defillama.com/hacks) | hacks recorded |

## How it works

- `scripts/update.py` pulls every source, aggregates to Monday-start UTC weeks,
  and writes `data/weekly.csv` and `data/weekly.json`. Standard library only.
- `.github/workflows/update.yml` runs it every Tuesday at 06:17 UTC, commits the
  data, and deploys the static `index.html` to GitHub Pages.
- Component index = four-week trailing mean ÷ its 2024 median × 100 (EPSS is a
  level and is not averaged). Composite = geometric mean of the five components.

## Setup

- Repository secret `CF_RADAR_TOKEN`: a Cloudflare API token with *Account → Radar → Read*.
  Without it the DDoS columns keep their last values.
- Settings → Pages → Source: **GitHub Actions**.

Run locally: `CF_RADAR_TOKEN=... python scripts/update.py` (add `--backfill` to rebuild from 2023).

## Caveats

Every series measures true activity × detection × willingness to report × the
collector's coverage. More leak sites watched or more hacks catalogued looks like
more activity. Read changes over months; single weeks are noise.

Source: Ransomware.live. Not affiliated with any data provider.
