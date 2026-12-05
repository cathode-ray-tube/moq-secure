(async () => {
  const algorithms = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
  const message = new TextEncoder().encode(
    "ML-DSA browser benchmark — sample message"
  );
  const warmups = 2;
  const iterations = 10;

  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto is unavailable. Try an HTTPS page.");
  }

  for (const name of algorithms) {
    if (
      typeof SubtleCrypto?.supports === "function" &&
      !SubtleCrypto.supports("generateKey", name)
    ) {
      console.log(`${name}: unsupported`);
      continue;
    }

    try {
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

      const verifyOK = await crypto.subtle.verify(
        name,
        keyPair.publicKey,
        signature,
        message
      );

      if (!verifyOK) throw new Error("Signature verification failed");

      // Warm up sign/verify before timing.
      for (let i = 0; i < warmups; i++) {
        await crypto.subtle.sign(name, keyPair.privateKey, message);
        await crypto.subtle.verify(name, keyPair.publicKey, signature, message);
      }

      const timeOps = async (fn, count) => {
        const start = performance.now();
        for (let i = 0; i < count; i++) await fn();
        return (performance.now() - start) / count;
      };

      const keygenMs = await timeOps(
        () => crypto.subtle.generateKey(name, false, ["sign", "verify"]),
        iterations
      );

      const signMs = await timeOps(
        () => crypto.subtle.sign(name, keyPair.privateKey, message),
        iterations
      );

      const verifyMs = await timeOps(
        () => crypto.subtle.verify(name, keyPair.publicKey, signature, message),
        iterations
      );

      console.table([{
        algorithm: name,
        keygen_avg_ms: +keygenMs.toFixed(2),
        sign_avg_ms: +signMs.toFixed(2),
        verify_avg_ms: +verifyMs.toFixed(2),
        signature_bytes: signature.byteLength,
        iterations
      }]);
    } catch (err) {
      console.warn(`${name}: unavailable or failed`, err);
    }
  }
})();

