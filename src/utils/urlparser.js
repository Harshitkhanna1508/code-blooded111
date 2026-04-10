export function normalizeUrl(rawUrl) {
  const value = rawUrl.trim();

  if (!value) {
    throw new Error("URL is required");
  }

  if (/^https?:\/\//i.test(value)) {
    return value;
  }

  if (/^[a-z]+:\/\//i.test(value)) {
    return value;
  }

  return `https://${value}`;
}

export function parseUrl(rawUrl) {
  const normalizedUrl = normalizeUrl(rawUrl);
  const parsed = new URL(normalizedUrl);

  const hostname = parsed.hostname;
  const parts = hostname.split(".");
  const topLevelDomain = parts.at(-1) || "";
  const rootLabel = parts.length >= 2 ? parts.at(-2) : parts[0];
  const subdomains = parts.length >= 2 ? parts.slice(0, -2) : [];
  const publicSuffixLike = parts.length >= 2;
  const looksLikeLocalhost = hostname === "localhost";
  const hasOnlyValidHostnameChars = /^[-a-z0-9.]+$/i.test(hostname);

  // Shannon entropy — computed only on the root domain label
  // (using full hostname inflates entropy with dots and known subdomains)
  const entropy = (str) => {
    if (!str || str.length === 0) return 0;
    const freq = {};
    for (const c of str) freq[c] = (freq[c] || 0) + 1;
    return Object.values(freq).reduce((e, f) => {
      const p = f / str.length;
      return e - p * Math.log2(p);
    }, 0);
  };

  return {
    normalizedUrl,
    protocol: parsed.protocol,
    hostname,
    hostnameLabels: parts.length,
    topLevelDomain,
    rootLabel,
    publicSuffixLike,
    looksLikeLocalhost,
    hasOnlyValidHostnameChars,
    subdomain: subdomains.join("."),
    subdomainDepth: subdomains.length,
    path: parsed.pathname,
    pathSegments: parsed.pathname.split("/").filter(Boolean),
    queryParams: [...parsed.searchParams.keys()],
    fullLength: normalizedUrl.length,
    // Entropy is calculated on the root label only (e.g. "xkrtqpz" not "www.xkrtqpz.com")
    domainEntropy: parseFloat(entropy(rootLabel || "").toFixed(2)),
    isIPAddress: /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname),
    hasPunycode: hostname.includes("xn--"),
    port: parsed.port || "",
  };
}
