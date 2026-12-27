# Lighthouse scores

Measured with Lighthouse 12 (mobile emulation, Moto G, 4x CPU throttle, simulated slow 4G), headless Chrome, cold load. The numbers are a single sample per run, not an average.

| page | run | performance | accessibility | best practices | SEO | CLS |
|---|---|---|---|---|---|---|
| index.html | 24 Dec 2026, first measurement | 100 | 100 | 100 | 100 | 0 |
| index.html | 27 Dec 2026, after the parser, console and asset-stamp work | 100 | 100 | 100 | 100 | 0 |
| console.html | 27 Dec 2026, never measured before | 100 | 100 | 100 | 100 | 0 |

Console page detail: largest contentful paint 1.1 s on the first run and 0.9 s on a second run of the same unchanged page, total blocking time 0 ms, cumulative layout shift 0, total byte weight 149 KiB.

## Why two runs are reported

A single score tells you nothing about whether a change moved it. The console page was run twice on the same deployed page: the four category scores were identical and largest contentful paint moved 0.2 s. So the scores are stable enough to compare across changes and the timings are a sample, not a measurement of any particular change. A score that swung between runs would not be reported here at all.

The same rule applies to load timings taken through a shared browser session rather than Lighthouse's own: on an unchanged page they moved by seconds between runs, which is a measurement of the session, not of the page. Those numbers are not used.

## Bytes on the wire

Compressed transfer size of the landing page's own assets, fetched from the live URL with `curl --compressed`:

| asset | bytes |
|---|---|
| index.html | 6,438 |
| style.css | 3,092 |
| app.js | 8,314 |
| fonts/fonts.css | 956 |
| favicon.ico | 1,477 |

That is about 20 KiB before fonts. The 14 woff2 files total 416 KiB on disk, but each `@font-face` is subset by `unicode-range`, so a reader downloads only the Latin subsets the page actually uses; the 149 KiB Lighthouse total byte weight is the browser's own count of what was transferred.

## What these numbers do not claim

- Lighthouse measures the page, not the tool. A 100 here says the page loads fast and is marked up correctly. It says nothing about whether the analyser behind it is right, which is what the measured tables on the page are for.
- Mobile emulation only. Desktop scores are higher and are not shown.
- A run is a sample. Treat a one-point difference between runs as noise; the two-run check above is the evidence that these particular scores are not noise.
