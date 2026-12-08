// webcrypto benchmarking of ml-dsa, 5 batches of 100 operations per variant ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
// attempts to simulate signing of video frames
// tested on chrome > 155
// likely to also work in Microsoft Edge
// ml-dsa does not appear to be supported yet in other browsers
// can be quickly run in browser console

(async () => {
  const algorithms = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
  const inputBytes = Math.round(2_000_000 / 8 / 30); // 2 Mbit/s, 30 fps
  const batches = 5;
  const opsPerBatch = 100;
  const warmups = 5;

  const message = new Uint8Array(inputBytes);
  crypto.getRandomValues(message);

  const median = values => {
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2
      ? sorted[mid]
      : (sorted[mid - 1] + sorted[mid]) / 2;
  };

  const measure = async fn => {
    const times = [];
    for (let batch = 0; batch < batches; batch++) {
      const start = performance.now();
      for (let i = 0; i < opsPerBatch; i++) await fn();
      times.push((performance.now() - start) / opsPerBatch);
    }
    return {
      median: median(times),
      min: Math.min(...times),
      max: Math.max(...times)
    };
  };

  for (const name of algorithms) {
    try {
      if (
        typeof SubtleCrypto?.supports === "function" &&
        !SubtleCrypto.supports("generateKey", name)
      ) {
        console.log(`${name}: unsupported`);
        continue;
      }

      const keys = await crypto.subtle.generateKey(
        name, false, ["sign", "verify"]
      );
      const signature = await crypto.subtle.sign(name, keys.privateKey, message);

      for (let i = 0; i < warmups; i++) {
        await crypto.subtle.sign(name, keys.privateKey, message);
        await crypto.subtle.verify(name, keys.publicKey, signature, message);
      }

      const sign = await measure(
        () => crypto.subtle.sign(name, keys.privateKey, message)
      );
      const verify = await measure(
        () => crypto.subtle.verify(name, keys.publicKey, signature, message)
      );

      console.table([{
        algorithm: name,
        estimated_frame_bytes: message.byteLength,
        sign_median_ms: +sign.median.toFixed(3),
        sign_range_ms: `${sign.min.toFixed(3)}–${sign.max.toFixed(3)}`,
        verify_median_ms: +verify.median.toFixed(3),
        verify_range_ms: `${verify.min.toFixed(3)}–${verify.max.toFixed(3)}`,
        signature_bytes: signature.byteLength
      }]);
    } catch (err) {
      console.warn(`${name}: failed`, err);
    }
  }
})();
