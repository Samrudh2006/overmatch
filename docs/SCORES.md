# Lighthouse scores

Measured on the live page with Lighthouse 12 (mobile emulation, Moto G, 4x CPU throttle, simulated slow 4G), headless Chrome, cold load. One run per page; the numbers are a single sample, not an average.

Page: https://samrudh2006.github.io/overmatch/

This page had never been measured before the current run, so there is no true before row. The current row is the first measurement and it was taken after the landmark and favicon commit, so it is not a clean baseline either.

| run | performance | accessibility | best practices | SEO | CLS |
|---|---|---|---|---|---|
| current | 100 | 100 | 100 | 100 | 0 |

Largest Contentful Paint 1.17s, Total Blocking Time 0ms, Cumulative Layout Shift 0.000.

## What these numbers do not claim

- A single cold run. Re-running moves each score by a point or two; treat a one-point difference as noise, not a change.
- Mobile emulation only. Desktop scores are higher and are not shown here.
- Lighthouse measures the page, not the tool. A 100 here says the page loads fast and is marked up correctly. It says nothing about whether the analyser behind it is right, which is what the measured tables on the page are for.
