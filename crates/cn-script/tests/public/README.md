These two MIT-licensed panel scripts are verbatim test data from
https://github.com/18798aa12/proxy-scripts/tree/e203943012856727701ba594db994cdaebf88fe5/surge
with the root LICENSE from that same revision.

Git blob IDs:

- surge-ip-panel.js: ce9582e902b12c018cd72c3faf784a9f6559e14d
- surge-speed-panel.js: 622b0dc5f37370c05fe98543b78c3180bdf21a5d
- LICENSE: 14fac913ccf80234b1848540089a3bbcb6e5283d

Only public_panels.rs includes these sources. Its HTTP handler returns synthetic
data or is absent; do not connect the fixtures to a network-enabled host.
