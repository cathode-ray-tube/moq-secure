# Browser benchmarks (Chrome only)

These scripts benchmark Web Crypto ML-DSA signing and verification in a browser.

- `ml-dsa-webcrypto-bench.js` — benchmarks `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`, using 5 batches of 100 operations per variant.
- `ml-dsa-webcrypto-bench-2.js` — as above with simulated video frames.

Run a script in the browser console for a quick test. These scripts have been tested in Chrome versions later than 155. Also thought to work in Microsoft Edge (155+). ML-DSA does not appear to be supported yet in other browsers.
