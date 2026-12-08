// webcrypto benchmarking of ml-dsa, 5 batches of 100 operations per variant ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
// basic message signing - for simulated video frames, see the ml-dsa-webcrypto-bench-2.js
// tested on chrome > 155
// likely to also work in Microsoft Edge
// ml-dsa does not appear to be supported yet in other browsers
// can be quickly run in browser console

(async () => {
  const algorithms = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
  const message = new TextEncoder().encode(
    "ML-DSA browser benchmark — sample message"
  );
  const warmups = 5;
  const batches = 5;
  const opsPerBatch = 100;

  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto is unavailable. Try an HTTPS page.");
  }

  const median = values => {
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2
      ? sorted[mid]
      : (sorted[mid - 1] + sorted[mid]) / 2;
  };

  const measure = async fn => {
    const results = [];
    for (let batch = 0; batch < batches; batch++) {
      const start = performance.now();
      for (let i = 0; i < opsPerBatch; i++) await fn();
      results.push((performance.now() - start) / opsPerBatch);
    }
    return {
      median: median(results),
      min: Math.min(...results),
      max: Math.max(...results)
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

      const keyPair = await crypto.subtle.generateKey(
        name,
        false,
        ["sign", "verify"]
      );
      const signature = await crypto.subtle.sign(
        name,
        keyPair.privateKey,
        message
      );

      if (!await crypto.subtle.verify(name, keyPair.publicKey, signature, message)) {
        throw new Error("Signature verification failed");
      }

      for (let i = 0; i < warmups; i++) {
        await crypto.subtle.generateKey(name, false, ["sign", "verify"]);
        await crypto.subtle.sign(name, keyPair.privateKey, message);
        await crypto.subtle.verify(name, keyPair.publicKey, signature, message);
      }

      const keygen = await measure(
        () => crypto.subtle.generateKey(name, false, ["sign", "verify"])
      );
      const sign = await measure(
        () => crypto.subtle.sign(name, keyPair.privateKey, message)
      );
      const verify = await measure(
        () => crypto.subtle.verify(name, keyPair.publicKey, signature, message)
      );

      console.table([{
        algorithm: name,
        keygen_median_ms: +keygen.median.toFixed(3),
        keygen_range_ms: `${keygen.min.toFixed(3)}–${keygen.max.toFixed(3)}`,
        sign_median_ms: +sign.median.toFixed(3),
        sign_range_ms: `${sign.min.toFixed(3)}–${sign.max.toFixed(3)}`,
        verify_median_ms: +verify.median.toFixed(3),
        verify_range_ms: `${verify.min.toFixed(3)}–${verify.max.toFixed(3)}`,
        signature_bytes: signature.byteLength,
        ops_per_batch: opsPerBatch,
        batches
      }]);
    } catch (err) {
      console.warn(`${name}: unavailable or failed`, err);
    }
  }
})();

