// ─── DATASET: Risky TLDs (free / abused registries) ────────────────────────
const RISKY_TLDS = new Set([
  "tk", "ml", "ga", "cf", "pw", "xyz", "top", "click",
  "loan", "work", "party", "gq", "buzz", "racing", "icu",
  "cam", "surf", "rest", "fit", "monster", "sbs", "cfd",
  "cyou", "quest", "beauty", "hair", "skin", "boats", "stream",
  "download", "win", "bid", "date", "review", "science",
  "accountant", "cricket", "faith", "trade", "zip", "mov",
  "country", "kim", "men", "gdn", "pro", "bar", "vip",
  "link", "club", "live", "world", "space", "website",
]);

// ─── DATASET: Brands that attackers impersonate ──────────────────────────────
const BRAND_LIST = [
  // Big Tech
  "google", "facebook", "apple", "amazon", "microsoft", "yahoo",
  "netflix", "instagram", "twitter", "linkedin", "tiktok", "snapchat",
  "youtube", "reddit", "pinterest", "tumblr", "whatsapp", "telegram",
  // Email / Cloud
  "outlook", "hotmail", "gmail", "icloud", "dropbox", "onedrive",
  "gdrive", "googledrive",
  // Finance / Banking
  "paypal", "bankofamerica", "chase", "wellsfargo", "citibank",
  "barclays", "hsbc", "santander", "natwest", "lloyds", "halifax",
  "americanexpress", "amex", "discover", "capitalone", "usbank",
  "coinbase", "binance", "kraken", "crypto", "blockchain",
  "venmo", "cashapp", "zelle", "stripe", "wise", "revolut",
  // Shopping
  "ebay", "walmart", "target", "bestbuy", "etsy", "aliexpress",
  "alibaba", "shopify",
  // Shipping
  "usps", "fedex", "dhl", "ups", "royalmail",
  // Gaming / Tech
  "steam", "epicgames", "roblox", "discord", "twitch", "spotify",
  "adobe", "norton", "mcafee", "kaspersky", "avast",
  // Gov / Healthcare
  "irs", "gov", "medicare", "socialsecurity", "dmv",
];

// ─── DATASET: Phishing keyword combos (path OR hostname) ─────────────────────
const PHISHING_KEYWORDS = [
  ["login", "verify"], ["login", "account"], ["login", "secure"],
  ["secure", "update"], ["secure", "verify"], ["secure", "account"],
  ["confirm", "password"], ["verify", "identity"], ["verify", "account"],
  ["verify", "payment"], ["account", "suspended"], ["account", "locked"],
  ["account", "recover"], ["account", "verify"], ["account", "limit"],
  ["account", "restrict"], ["account", "expire"],
  ["update", "billing"], ["update", "payment"], ["password", "update"],
  ["reset", "password"], ["reset", "account"],
  ["unlock", "account"], ["confirm", "identity"],
  ["security", "alert"], ["security", "verify"],
  ["signin", "verify"], ["authenticate", "account"],
  ["validate", "payment"], ["payment", "confirm"],
  ["reactivate", "account"], ["resolve", "account"],
];

// ─── DATASET: Individual suspicious URL tokens ────────────────────────────────
const SUSPICIOUS_TOKENS = [
  "login", "verify", "secure", "account", "update", "password",
  "billing", "payment", "confirm", "wallet", "recover", "support",
  "signin", "authenticate", "credential", "suspend", "restrict",
  "unlock", "expire", "alert", "urgent", "immediately", "validate",
  "reactivate", "restore", "unauthorized", "compromised", "resolve",
  "token", "otp", "2fa", "mfa", "verification", "captcha",
  "checkout", "invoice", "refund", "claim", "prize", "reward",
  "winner", "congratulations", "free", "gift", "bonus",
];

// ─── DATASET: Redirect / open-redirect query param names ─────────────────────
const REDIRECT_PARAMS = new Set([
  "redirect", "redirect_url", "redirect_uri", "url", "target",
  "next", "continue", "return", "return_to", "returnurl",
  "goto", "dest", "destination", "rurl", "forward", "link",
  "out", "exit", "jump", "ref", "referer",
]);

// ─── DATASET: Common / trusted TLDs (not flagged as Unrecognized) ─────────────
const COMMON_TLDS = new Set([
  "com", "org", "net", "edu", "gov", "mil", "int", "io", "co", "app",
  "dev", "ai", "biz", "info", "me", "us", "uk", "in", "ca", "au",
  "de", "fr", "jp", "cn", "ru", "br", "it", "es", "nl", "se", "ch",
  "eu", "tv", "site", "online", "store", "tech", "gg", "nz", "sg",
  "za", "mx", "ar", "id", "ph", "ng", "ke", "pk", "bd",
]);

// ─── DATASET: Free / bulletproof hosting providers used by attackers ──────────
const KNOWN_ABUSED_HOSTS = new Set([
  "000webhostapp.com", "weebly.com", "wix.com", "wixsite.com",
  "wordpress.com", "blogspot.com", "blogger.com", "tumblr.com",
  "github.io", "gitlab.io", "netlify.app", "vercel.app",
  "firebaseapp.com", "web.app", "glitch.me", "repl.co", "replit.dev",
  "surge.sh", "pages.dev", "workers.dev", "render.com",
  "onrender.com", "fly.dev", "adaptable.io",
  "altervista.org", "jimdo.com", "yolasite.com",
  "bsite.net", "freehosting.com", "freehostia.com",
  "x10host.com", "infinityfree.net", "epizy.com",
]);

// ─── DATASET: Dangerous file extensions in URL path ───────────────────────────
const DANGEROUS_EXTENSIONS = new Set([
  "exe", "bat", "cmd", "ps1", "vbs", "js", "jar", "apk",
  "msi", "dmg", "sh", "py", "php", "scr", "pif", "com",
  "hta", "wsf", "lnk", "iso", "img",
]);

// ─── DATASET: Known short-link / redirector services ─────────────────────────
const SHORTLINK_HOSTS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
  "buff.ly", "adf.ly", "bc.vc", "sh.st", "ouo.io", "shorte.st",
  "clck.ru", "cutt.ly", "rebrand.ly", "short.io",
]);

// ─── Homoglyph / leet-speak character map ─────────────────────────────────────
const HOMOGLYPH_MAP = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
  "6": "g", "7": "t", "8": "b", "9": "g", "@": "a",
  "!": "i", "$": "s", "+": "t",
};

// ─── Levenshtein edit-distance ────────────────────────────────────────────────
function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
  return dp[a.length][b.length];
}

/** Normalize homoglyphs → canonical letters so "g00gle" → "google" */
function normalizeHomoglyphs(str) {
  return str.split("").map(c => HOMOGLYPH_MAP[c] || c).join("");
}

/** Extract file extension from a URL path */
function getPathExtension(path) {
  const m = path.match(/\.([a-z0-9]{1,6})(?:\?|$)/i);
  return m ? m[1].toLowerCase() : null;
}

// ─── MAIN HEURISTICS ENGINE ───────────────────────────────────────────────────
export function runHeuristics(parsed) {
  const signals = [];
  let score = 0;

  const pushSignal = (level, name, desc, weight, category = "general") => {
    signals.push({ level, name, desc, weight, category });
    score += weight;
  };

  const hostnameLower     = parsed.hostname.toLowerCase();
  const domainRoot        = parsed.rootLabel.toLowerCase();
  const pathLower         = parsed.path.toLowerCase();
  const fullUrlLower      = parsed.normalizedUrl.toLowerCase();
  const hostnameTokens    = hostnameLower.split(/[\W_]+/).filter(Boolean);
  const pathTokens        = pathLower.split(/[._/?=&-]+/).filter(Boolean);
  const queryLower        = parsed.queryParams.map(p => p.toLowerCase());
  const rootVowels        = (domainRoot.match(/[aeiou]/g) || []).length;
  const rootConsonantRatio = domainRoot.length === 0
    ? 0 : (domainRoot.length - rootVowels) / domainRoot.length;

  const normalizedRoot = normalizeHomoglyphs(domainRoot);

  // ══════════════════════════════════════════════════════════════════════════
  // TIER 1 — CRITICAL (immediate red flags)
  // ══════════════════════════════════════════════════════════════════════════

  // Dangerous URI scheme (javascript:, data:, vbscript:)
  if (/^(data|javascript|vbscript):/i.test(parsed.normalizedUrl)) {
    pushSignal("red", "Dangerous URI scheme",
      `The URL uses the "${parsed.protocol}" scheme which can execute arbitrary code directly in the browser. This is a known XSS and drive-by attack vector.`,
      60, "injection");
  }

  // @ in URL — hides real destination
  if (parsed.normalizedUrl.includes("@") && !parsed.normalizedUrl.startsWith("mailto:")) {
    pushSignal("red", "Credential-style URL",
      `The URL contains an @ symbol before the hostname. Browsers treat everything before @ as credentials and silently redirect to the real (malicious) host afterward — e.g. "paypal.com@evil.com" actually loads evil.com.`,
      55, "deception");
  }

  // Invalid hostname characters
  if (!parsed.hasOnlyValidHostnameChars) {
    pushSignal("red", "Invalid hostname format",
      `The hostname contains characters (${parsed.hostname}) that are not allowed in standard domain names. This can be a sign of encoding tricks or URL injection.`,
      42, "structure");
  }

  // ── Typosquatting: raw edit distance ──
  let typosquatBrand = null;
  for (const brand of BRAND_LIST) {
    if (domainRoot === brand) break; // official domain, skip
    const dist = levenshtein(domainRoot, brand);
    if (dist > 0 && dist <= 2) {
      typosquatBrand = brand;
      pushSignal("red", "Typosquatting detected",
        `The domain root "${domainRoot}" is only ${dist} character${dist > 1 ? "s" : ""} away from the legitimate brand "${brand}". Attackers register near-identical domains to trick users who mistype URLs.`,
        52, "impersonation");
      break;
    }
  }

  // ── Homoglyph / leet-speak typosquatting ──
  if (!typosquatBrand && normalizedRoot !== domainRoot) {
    for (const brand of BRAND_LIST) {
      const dist = levenshtein(normalizedRoot, brand);
      if (dist <= 1) {
        pushSignal("red", "Homoglyph / leet-speak attack",
          `"${domainRoot}" uses character substitution (e.g. "0" for "o", "1" for "l") to visually impersonate "${brand}". When decoded, the domain collapses to "${normalizedRoot}" — almost identical to a trusted brand.`,
          58, "impersonation");
        break;
      }
    }
  }

  // ── Brand impersonation in subdomain ──
  for (const brand of BRAND_LIST) {
    const mentionsBrand =
      hostnameTokens.includes(brand) ||
      hostnameLower.includes(`${brand}-`) ||
      hostnameLower.includes(`-${brand}`) ||
      hostnameLower.startsWith(`${brand}.`);
    const isOfficialRoot = domainRoot === brand;

    if (mentionsBrand && !isOfficialRoot) {
      pushSignal("red", "Brand name in subdomain",
        `The hostname uses "${brand}" as a subdomain label (e.g. "paypal.evil.com") while the actual registered domain is "${domainRoot}.${parsed.topLevelDomain}". This is a classic phishing subdomain trick to fool users who only glance at the start of the URL.`,
        42, "impersonation");
      break;
    }
  }

  // ── Brand name in URL path ──
  for (const brand of BRAND_LIST) {
    const brandInPath = pathTokens.includes(brand) || pathLower.includes(`/${brand}/`);
    if (brandInPath && domainRoot !== brand) {
      pushSignal("amber", "Brand name in URL path",
        `The path contains "${brand}" but the domain is "${domainRoot}.${parsed.topLevelDomain}". Phishing pages often mimic legitimate brand paths (e.g. "evil.com/paypal/login") to make the page look real.`,
        28, "impersonation");
      break;
    }
  }

  // ── Phishing keywords in domain/hostname ──
  for (const [kw1, kw2] of PHISHING_KEYWORDS) {
    if (hostnameLower.includes(kw1) && hostnameLower.includes(kw2)) {
      pushSignal("red", "Phishing keywords in domain",
        `The domain itself contains the suspicious word combination "${kw1}" + "${kw2}". Legitimate services never embed these action words into their domain name — this pattern is a hallmark of credential-harvesting sites.`,
        35, "keywords");
      break;
    }
  }

  // ── Risky TLD ──
  if (RISKY_TLDS.has(parsed.topLevelDomain)) {
    pushSignal("red", "High-risk TLD",
      `.${parsed.topLevelDomain} is on the list of top-abused free or cheap TLDs. Malware distribution and phishing campaigns disproportionately use these extensions because they are available for free or near-free through services like Freenom.`,
      32, "tld");
  }

  // ── IP address as host ──
  if (parsed.isIPAddress) {
    pushSignal("red", "Raw IP address used as host",
      `The URL uses a raw IP address (${parsed.hostname}) instead of a domain name. No legitimate website asks users to visit bare IP addresses. This technique is commonly used to bypass domain-reputation filters and hide the attacker's infrastructure.`,
      42, "structure");
  }

  // ── Punycode / IDN homograph ──
  if (parsed.hasPunycode) {
    pushSignal("red", "Punycode / IDN homograph",
      `The domain uses Punycode encoding (xn--...) which represents internationalized characters. Attackers register domains with Unicode look-alike characters (e.g. Cyrillic "а" vs Latin "a") that are visually identical to real brands — known as an IDN homograph attack.`,
      38, "deception");
  }

  // ── Known abused free hosting providers ──
  for (const host of KNOWN_ABUSED_HOSTS) {
    if (hostnameLower.endsWith(host) || hostnameLower === host) {
      pushSignal("amber", "Free / abused hosting provider",
        `The site is hosted on "${host}", a free hosting service that is frequently abused by phishing campaigns and malware distributors because it requires no identity verification and provides instant site creation.`,
        28, "hosting");
      break;
    }
  }

  // ── Known URL shortener ──
  for (const host of SHORTLINK_HOSTS) {
    if (hostnameLower === host || hostnameLower.endsWith(`.${host}`)) {
      pushSignal("amber", "URL shortener / redirector",
        `This URL goes through "${host}", a link shortening service. Shorteners hide the real destination and are heavily used in phishing emails/SMS to bypass URL scanners. Always expand short links before clicking.`,
        22, "deception");
      break;
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // TIER 2 — MODERATE (structural / behavioral signals)
  // ══════════════════════════════════════════════════════════════════════════

  // Single-label host (no TLD)
  if (!parsed.publicSuffixLike && !parsed.looksLikeLocalhost && !parsed.isIPAddress) {
    pushSignal("amber", "Single-label hostname",
      `"${parsed.hostname}" has no top-level domain (e.g. ".com"). This does not look like a public website. It could be an internal hostname or a deliberately obfuscated URL.`,
      20, "structure");
  }

  // Unrecognized TLD
  if (
    parsed.publicSuffixLike &&
    /^[a-z]+$/i.test(parsed.topLevelDomain) &&
    parsed.topLevelDomain.length >= 2 &&
    !COMMON_TLDS.has(parsed.topLevelDomain) &&
    !RISKY_TLDS.has(parsed.topLevelDomain)
  ) {
    pushSignal("amber", "Unrecognized TLD",
      `.${parsed.topLevelDomain} is not in the scanner's list of common public TLDs. While it may be legitimate, uncommon TLDs are often chosen specifically because they are overlooked by spam filters.`,
      20, "tld");
  }

  // HTTP (no encryption)
  if (parsed.protocol === "http:") {
    pushSignal("amber", "Unencrypted HTTP connection",
      `The URL uses HTTP instead of HTTPS. All data exchanged (passwords, personal info) is transmitted in plain text and can be intercepted. Modern phishing sites do often use HTTPS, but HTTP is still a red flag — especially combined with other signals.`,
      14, "security");
  }

  // Keyword combos in path
  for (const [kw1, kw2] of PHISHING_KEYWORDS) {
    if (pathLower.includes(kw1) && pathLower.includes(kw2)) {
      pushSignal("amber", "Phishing keyword combo in path",
        `The URL path contains "${kw1}" and "${kw2}" together. This combination is a very common pattern in phishing page URLs designed to imitate account-management or security flows (e.g. /secure/verify-account).`,
        24, "keywords");
      break;
    }
  }

  // Multiple suspicious tokens
  const matchingTokens = SUSPICIOUS_TOKENS.filter(
    t => hostnameTokens.includes(t) || pathTokens.includes(t)
  );
  if (matchingTokens.length >= 3) {
    pushSignal("red", "Multiple suspicious terms",
      `The URL contains ${matchingTokens.length} high-risk terms: "${matchingTokens.slice(0, 5).join('", "')}". The accumulation of social-engineering words (urgency, credentials, financial actions) is a strong indicator of a phishing page.`,
      28, "keywords");
  } else if (matchingTokens.length >= 2) {
    pushSignal("amber", "Suspicious wording",
      `The URL contains the terms "${matchingTokens.join('", "')}" which are associated with credential theft and social engineering attacks.`,
      18, "keywords");
  }

  // Excessive subdomains
  const hyphenCount = (hostnameLower.match(/-/g) || []).length;
  if (parsed.subdomainDepth >= 3) {
    pushSignal("amber", "Excessive subdomain depth",
      `The hostname has ${parsed.subdomainDepth} subdomain levels (e.g. "a.b.c.evil.com"). Attackers stack subdomains to make a malicious domain look like a real internal URL or to pad the visible part of the address bar with trusted-looking text.`,
      20, "structure");
  } else if (parsed.subdomainDepth === 2) {
    pushSignal("amber", "Deep subdomain nesting",
      `The hostname has 2 subdomain levels. While not unusual for large organizations, combined with other signals this can indicate an attempt to obscure the real domain.`,
      10, "structure");
  }

  // Unusual port
  if (parsed.port && !["80", "443", "8080", "8443"].includes(parsed.port)) {
    pushSignal("amber", "Non-standard port number",
      `The URL specifies port ${parsed.port}. Legitimate public websites operate on standard ports (80/443). Non-standard ports are often used by malware C2 servers or phishing kits running on compromised machines.`,
      16, "structure");
  }

  // URL length
  if (parsed.fullLength > 200) {
    pushSignal("amber", "Very long URL",
      `The URL is ${parsed.fullLength} characters — unusually long. Extremely long URLs are used to hide the real domain by burying it in a sea of parameters, or to carry encoded payloads.`,
      18, "structure");
  } else if (parsed.fullLength > 120) {
    pushSignal("amber", "Long URL",
      `The URL is ${parsed.fullLength} characters, which is longer than typical. Phishing URLs tend to be longer because they embed redirect chains and fake path segments.`,
      10, "structure");
  }

  // Domain entropy
  if (parsed.domainEntropy > 4.0) {
    pushSignal("red", "Very high domain entropy",
      `The domain "${domainRoot}" has a Shannon entropy of ${parsed.domainEntropy} — very high, strongly suggesting it was algorithmically generated (DGA — Domain Generation Algorithm). Malware uses DGA domains to evade blocklists.`,
      28, "entropy");
  } else if (parsed.domainEntropy > 3.5) {
    pushSignal("amber", "High domain entropy",
      `The domain "${domainRoot}" has a Shannon entropy of ${parsed.domainEntropy}, suggesting it may be randomly generated rather than a real brand. Low-readability domains are a common trait of malicious infrastructure.`,
      16, "entropy");
  }

  // Hyphens
  if (hyphenCount >= 3) {
    pushSignal("amber", "Excessive hyphens in hostname",
      `The hostname contains ${hyphenCount} hyphens. Domains like "secure-account-login-paypal.com" use excessive hyphens to string together trust-keywords while avoiding a genuine brand domain.`,
      22, "structure");
  } else if (hyphenCount >= 2) {
    pushSignal("amber", "Multiple hyphens in hostname",
      `The hostname contains ${hyphenCount} hyphens. While not conclusive, hyphen-heavy domains are frequently generated by phishing kits.`,
      12, "structure");
  }

  // Digit-heavy hostname
  const digitCount = (hostnameLower.match(/\d/g) || []).length;
  if (digitCount >= 5) {
    pushSignal("amber", "Digit-heavy hostname",
      `The hostname contains ${digitCount} digits. A high digit count is characteristic of auto-generated malicious domains and bulletproof hosting IPs embedded in hostnames.`,
      16, "structure");
  } else if (digitCount >= 3) {
    pushSignal("amber", "Digits in hostname",
      `The hostname contains ${digitCount} digits — slightly unusual for a legitimate public website.`,
      10, "structure");
  }

  // Redirect params
  const foundRedirectParams = queryLower.filter(p => REDIRECT_PARAMS.has(p));
  if (foundRedirectParams.length > 0) {
    pushSignal("amber", "Open redirect parameter",
      `The query string includes the parameter${foundRedirectParams.length > 1 ? "s" : ""} "${foundRedirectParams.join('", "')}" — commonly exploited in open-redirect attacks. A trusted site can be used as a hop to silently send visitors to a malicious destination.`,
      18, "redirects");
  }

  // Random-looking domain label (consonant-heavy)
  if (domainRoot.length >= 7 && rootVowels <= 1 && rootConsonantRatio >= 0.85) {
    pushSignal("amber", "Random-looking domain label",
      `The domain root "${domainRoot}" is ${Math.round(rootConsonantRatio * 100)}% consonants with only ${rootVowels} vowel(s). Human-chosen domain names typically have a natural vowel/consonant balance; this pattern suggests algorithmic generation.`,
      22, "entropy");
  }

  // Dangerous file extension in path
  const ext = getPathExtension(parsed.path);
  if (ext && DANGEROUS_EXTENSIONS.has(ext)) {
    pushSignal("red", "Dangerous file type in path",
      `The URL path ends in ".${ext}" — a file type that can execute code on the victim's machine. Legitimate websites do not typically link to executable files; this is a major malware distribution indicator.`,
      40, "payload");
  }

  // URL encoding obfuscation
  if (/%25[0-9a-f]{2}/i.test(fullUrlLower)) {
    pushSignal("amber", "Double URL-encoding",
      `The URL contains double-encoded characters (%25xx). This is a known evasion technique to bypass URL filters while still delivering the decoded payload to the browser.`,
      20, "obfuscation");
  } else if (/%2f/i.test(fullUrlLower) && !parsed.path.includes("%2f")) {
    pushSignal("amber", "URL encoding obfuscation",
      `The URL uses encoded slashes (%2F), which can be used to hide path traversal attacks or disguise the true structure of the URL from security filters.`,
      14, "obfuscation");
  }

  // Excessive dots in hostname
  const dotCount = (hostnameLower.match(/\./g) || []).length;
  if (dotCount >= 5) {
    pushSignal("amber", "Excessive dots in hostname",
      `The hostname has ${dotCount} dots — an unusually high number of labels. Attackers use deeply nested subdomains to obscure the actual registered domain which appears at the end.`,
      16, "structure");
  }

  // Suspicious query string length
  const queryString = parsed.normalizedUrl.split("?")[1] || "";
  if (queryString.length > 300) {
    pushSignal("amber", "Oversized query string",
      `The query string is ${queryString.length} characters long. Excessively long query strings can carry base64-encoded exploit payloads, stolen tokens, or encoded redirect destinations.`,
      14, "payload");
  } else if (queryString.length > 150) {
    pushSignal("amber", "Long query string",
      `The query string is ${queryString.length} characters. While not definitive, long query strings combined with other signals suggest the URL may be carrying hidden data.`,
      8, "payload");
  }

  // Deep path nesting
  if (parsed.pathSegments && parsed.pathSegments.length >= 6) {
    pushSignal("amber", "Very deep path nesting",
      `The URL has ${parsed.pathSegments.length} path segments. Phishing pages often mimic the deep navigation structure of real sites (e.g. /en/auth/verify/account/step2/confirm) to appear legitimate.`,
      14, "structure");
  } else if (parsed.pathSegments && parsed.pathSegments.length >= 4) {
    pushSignal("amber", "Deep path nesting",
      `The URL has ${parsed.pathSegments.length} path segments, which is relatively deep and worth noting in the context of other signals.`,
      8, "structure");
  }

  // Base64-like content in path or query
  if (/[a-z0-9+/]{40,}={0,2}/i.test(queryString) || /[a-z0-9+/]{40,}={0,2}/i.test(parsed.path)) {
    pushSignal("amber", "Base64-encoded content detected",
      `The URL contains what appears to be a Base64-encoded string (40+ character block of alphanumeric+/= characters). Encoded payloads in URLs are used to pass exploit code, redirect targets, or tracking tokens that are hidden from human inspection.`,
      16, "obfuscation");
  }

  return { signals, score: Math.min(score, 100) };
}
