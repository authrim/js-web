import {
  AuthrimError,
  base64urlDecode,
  decodeJwt,
  type JwtVerifier,
  type HttpClient,
} from "@authrim/core";

/** Verify issuer JWTs with discovery JWKS; never follow key URLs from JWT headers. */
export function createBrowserJwtVerifier(
  http: HttpClient,
  crypto: Crypto = globalThis.crypto,
): JwtVerifier {
  const cache = new Map<string, { at: number; keys: JsonWebKey[] }>();
  return async (jwt, discovery, allowedAlgorithms) => {
    const { header, payload } = decodeJwt(jwt);
    const algorithms: Record<
      string,
      {
        key: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams;
        verify: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
        kty: string;
        curve?: string;
      }
    > = {
      RS256: {
        key: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        verify: "RSASSA-PKCS1-v1_5",
        kty: "RSA",
      },
      PS256: {
        key: { name: "RSA-PSS", hash: "SHA-256" },
        verify: { name: "RSA-PSS", saltLength: 32 },
        kty: "RSA",
      },
      ES256: {
        key: { name: "ECDSA", namedCurve: "P-256" },
        verify: { name: "ECDSA", hash: "SHA-256" },
        kty: "EC",
        curve: "P-256",
      },
      EdDSA: {
        key: "Ed25519",
        verify: "Ed25519",
        kty: "OKP",
        curve: "Ed25519",
      },
    };
    const algorithm = algorithms[header.alg];
    if (
      !algorithm ||
      !allowedAlgorithms.includes(header.alg) ||
      header.crit !== undefined ||
      header.b64 !== undefined ||
      !crypto?.subtle
    )
      throw new AuthrimError(
        "invalid_id_token",
        "Unsupported JWT algorithm or critical header",
      );
    const uri = new URL(discovery.jwks_uri);
    if (
      uri.protocol !== "https:" &&
      !(
        uri.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(uri.hostname)
      )
    )
      throw new AuthrimError("configuration_error", "JWKS requires HTTPS");
    const load = async (refresh: boolean) => {
      const existing = cache.get(uri.href);
      if (!refresh && existing && Date.now() - existing.at < 300000)
        return existing.keys;
      const response = await http.fetch<{ keys?: JsonWebKey[] }>(uri.href);
      if (
        !response.ok ||
        !Array.isArray(response.data?.keys) ||
        response.data.keys.length > 100
      )
        throw new AuthrimError(
          "invalid_id_token",
          "Unable to load issuer signing keys",
        );
      const keys = response.data.keys;
      cache.set(uri.href, { at: Date.now(), keys });
      return keys;
    };
    for (let attempt = 0; attempt < 2; attempt++) {
      const keys = (await load(attempt > 0)).filter((key) => {
        const kid = (key as JsonWebKey & { kid?: string }).kid;
        return (
          key.kty === algorithm.kty &&
          (!algorithm.curve || key.crv === algorithm.curve) &&
          (!header.kid || kid === header.kid) &&
          (!key.alg || key.alg === header.alg) &&
          (!key.use || key.use === "sig") &&
          (!key.key_ops || key.key_ops.includes("verify")) &&
          key.d === undefined
        );
      });
      if (keys.length === 1) {
        try {
          const key = await crypto.subtle.importKey(
            "jwk",
            keys[0],
            algorithm.key,
            false,
            ["verify"],
          );
          const parts = jwt.split(".");
          if (
            await crypto.subtle.verify(
              algorithm.verify,
              key,
              new Uint8Array(base64urlDecode(parts[2])),
              new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
            )
          )
            return payload;
        } catch {
          /* Refresh once for issuer key rotation, then reject. */
        }
      }
    }
    throw new AuthrimError(
      "invalid_id_token",
      "JWT signature verification failed",
    );
  };
}
