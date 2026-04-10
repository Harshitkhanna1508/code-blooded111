import { runHeuristics } from "./heuristics.js";
import { parseUrl } from "./urlparser.js";

// ─── STATUS CLASSIFICATION ────────────────────────────────────────────────────
function classifyStatus(score, signals) {
  const names = new Set(signals.map(s => s.name));
  const hasRedSignal = signals.some(s => s.level === "red");

  // Critical red signals with meaningful score → Malicious
  if (score >= 50 && hasRedSignal) return "Malicious";

  // High score alone → Malicious
  if (score >= 65) return "Malicious";

  // Any red signal → at minimum Suspicious
  if (hasRedSignal) return "Suspicious";

  // Medium score → Suspicious
  if (score >= 20) return "Suspicious";

  // Structural oddities
  if (
    names.has("Single-label hostname") ||
    names.has("Unrecognized TLD") ||
    names.has("Invalid hostname format") ||
    names.has("High-risk TLD") ||
    names.has("Open redirect parameter") ||
    names.has("Random-looking domain label") ||
    names.has("Phishing keyword combo in path") ||
    names.has("Free / abused hosting provider")
  ) {
    return "Suspicious";
  }

  return "Safe";
}

// ─── TYPE CLASSIFICATION ──────────────────────────────────────────────────────
function classifyType(signals, status) {
  const names = new Set(signals.map(s => s.name));

  // Phishing indicators (identity deception)
  if (
    names.has("Typosquatting detected") ||
    names.has("Homoglyph / leet-speak attack") ||
    names.has("Phishing keyword combo in path") ||
    names.has("Phishing keywords in domain") ||
    names.has("Punycode / IDN homograph") ||
    names.has("Brand name in subdomain") ||
    names.has("Brand name in URL path") ||
    names.has("Credential-style URL") ||
    names.has("Multiple suspicious terms")
  ) {
    return "Phishing";
  }

  // Malware / exploit delivery indicators
  if (
    names.has("Raw IP address used as host") ||
    names.has("Very high domain entropy") ||
    names.has("Dangerous URI scheme") ||
    names.has("Dangerous file type in path") ||
    names.has("Base64-encoded content detected") ||
    names.has("Double URL-encoding")
  ) {
    return "Malware";
  }

  // Spam / scam indicators
  if (
    names.has("High-risk TLD") ||
    names.has("High domain entropy") ||
    names.has("Open redirect parameter") ||
    names.has("URL shortener / redirector") ||
    names.has("Unrecognized TLD") ||
    names.has("Free / abused hosting provider")
  ) {
    return "Suspicious Domain";
  }

  // Spyware / tracking
  if (names.has("Oversized query string") || names.has("Long query string")) {
    return "Tracking / Spam";
  }

  if (status === "Safe") return "Legitimate";
  return "Unknown";
}

// ─── DETAILED EXPLANATION BUILDER ────────────────────────────────────────────
function buildExplanation(parsed, status, signals, type) {
  // If no signals, return a clean bill of health
  if (signals.length === 0) {
    return {
      summary: `No threat indicators were detected for ${parsed.hostname}. The URL structure appears normal.`,
      findings: [],
      verdict: "This URL passed all heuristic checks. No phishing, malware, or deception patterns were found.",
    };
  }

  const redSignals = signals.filter(s => s.level === "red");

  // ── Summary sentence ──
  let summary;
  if (status === "Malicious") {
    summary = `⚠️ ${parsed.hostname} is classified as MALICIOUS (${type}). ${redSignals.length} critical indicator${redSignals.length !== 1 ? "s" : ""} ${redSignals.length !== 1 ? "were" : "was"} detected. Do NOT visit this URL.`;
  } else if (status === "Suspicious") {
    const count = signals.length;
    summary = `🔶 ${parsed.hostname} raised ${count} warning${count !== 1 ? "s" : ""}. The URL shows characteristics consistent with ${type} activity. Proceed with extreme caution.`;
  } else {
    summary = `${parsed.hostname} appears relatively safe, but ${signals.length} minor signal${signals.length !== 1 ? "s" : ""} noted below.`;
  }

  // ── Per-category grouped findings ──
  const CATEGORY_LABELS = {
    injection:     "🔴 Code Injection Risk",
    deception:     "🔴 Deception / Obfuscation",
    impersonation: "🔴 Brand Impersonation",
    keywords:      "🟠 Phishing Keywords",
    tld:           "🟠 Suspicious TLD / Domain Extension",
    structure:     "🟠 Suspicious URL Structure",
    entropy:       "🟠 Domain Entropy (Auto-Generated)",
    security:      "🟡 Weak Security Practices",
    hosting:       "🟠 Abused Hosting Provider",
    redirects:     "🟠 Open Redirect Risk",
    payload:       "🔴 Possible Malicious Payload",
    obfuscation:   "🟠 URL Obfuscation Techniques",
    general:       "🟡 Additional Signals",
  };

  const grouped = {};
  for (const sig of signals) {
    const cat = sig.category || "general";
    if (!grouped[cat]) grouped[cat] = [];
    grouped[cat].push(sig);
  }

  const findings = Object.entries(grouped).map(([cat, sigs]) => ({
    category: CATEGORY_LABELS[cat] || cat,
    signals: sigs.map(s => ({
      name: s.name,
      desc: s.desc,
      level: s.level,
      weight: s.weight,
    })),
  }));

  // ── Verdict advice ──
  let verdict;
  if (status === "Malicious") {
    verdict = `BLOCK THIS URL. Multiple high-confidence indicators confirm this is a ${type.toLowerCase()} attempt. Never enter credentials or download files from this domain. If you arrived here via a link, check where it came from.`;
  } else if (status === "Suspicious") {
    if (type === "Phishing") {
      verdict = `Do not enter any login credentials, passwords, or payment info on this site. Verify the domain directly with the real company before proceeding.`;
    } else if (type === "Malware") {
      verdict = `Do not download any files from this URL. Ensure your antivirus is active. If you clicked this link, run a system scan.`;
    } else {
      verdict = `Treat this URL with caution. Verify the domain's legitimacy through independent means before interacting with any content.`;
    }
  } else {
    verdict = `The URL appears legitimate based on available heuristics. Always double-check the domain matches the service you expect.`;
  }

  return { summary, findings, verdict };
}

// ─── MAIN EXPORT ─────────────────────────────────────────────────────────────
export function analyzeUrl(rawUrl) {
  const parsed  = parseUrl(rawUrl);
  const { signals, score } = runHeuristics(parsed);
  const status  = classifyStatus(score, signals);
  const type    = classifyType(signals, status);
  const detail  = buildExplanation(parsed, status, signals, type);

  const normalizedSignals = signals.length > 0
    ? signals
    : [{
        level: "green",
        name: "No major risk signals",
        desc: "The URL did not match any phishing or malware heuristics in this scanner.",
        category: "general",
        weight: 0,
      }];

  return {
    url: parsed.normalizedUrl,
    status,
    type,
    confidence: score,
    signals: normalizedSignals,
    // Backwards-compatible flat explanation string
    explanation: detail.summary,
    // Rich structured detail for the UI
    detail,
    parsed,
  };
}
