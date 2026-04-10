console.log("Starting ThreatScan server...");

import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import dns from "node:dns/promises";
import { analyzeUrl } from "./src/utils/analyzer.js";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// ✅ Test route
app.get("/", (req, res) => {
  res.send("ThreatScan Server is running ✅");
});

async function probeWebsite(url, hostname) {
  if (hostname === "localhost") {
    return {
      exists: true,
      signals: [
        {
          level: "green",
          name: "Local development host",
          desc: "Hostname points to localhost, so it is treated as a local environment.",
        },
      ],
      scoreDelta: 0,
      explanation: "This URL points to a local development host.",
    };
  }

  try {
    const dnsRecords = await dns.lookup(hostname, { all: true });

    if (!dnsRecords || dnsRecords.length === 0) {
      return {
        exists: false,
        signals: [
          {
            level: "red",
            name: "Domain not resolvable",
            desc: "No DNS records were found for this hostname.",
          },
        ],
        scoreDelta: 45,
        explanation: "The hostname did not resolve in DNS, so it may not be a live website.",
      };
    }

    try {
      const response = await globalThis.fetch(url, {
        method: "HEAD",
        redirect: "follow",
        signal: globalThis.AbortSignal.timeout(3500),
      });

      return {
        exists: true,
        signals: [
          {
            level: "green",
            name: "Resolvable domain",
            desc: `DNS resolved successfully and the server responded with HTTP ${response.status}.`,
          },
        ],
        scoreDelta: 0,
        explanation: "The hostname resolved and returned an HTTP response.",
      };
    } catch {
      return {
        exists: true,
        signals: [
          {
            level: "amber",
            name: "Limited reachability",
            desc: "DNS resolved, but an HTTP response could not be confirmed from this environment.",
          },
        ],
        scoreDelta: 10,
        explanation: "The hostname exists in DNS, but the website response could not be verified.",
      };
    }
  } catch {
    return {
      exists: false,
      signals: [
        {
          level: "red",
          name: "Domain not resolvable",
          desc: "This hostname could not be resolved in DNS.",
        },
      ],
      scoreDelta: 45,
      explanation: "The hostname does not appear to resolve, so it may not be a real live website.",
    };
  }
}

function mergeAnalysis(analysis, probe) {
  const signals = [...analysis.signals];

  for (const signal of probe.signals) {
    if (!signals.some((existing) => existing.name === signal.name)) {
      signals.push(signal);
    }
  }

  let confidence = Math.min(100, analysis.confidence + probe.scoreDelta);
  let status = analysis.status;
  let type = analysis.type;
  let explanation = analysis.explanation;

  if (!probe.exists) {
    confidence = Math.max(confidence, 45);
    status = "Suspicious";
    type = type === "Legitimate" ? "Unknown" : type;
    explanation = `${analysis.explanation} ${probe.explanation}`.trim();
  } else if (probe.explanation && !explanation.includes(probe.explanation)) {
    explanation = `${analysis.explanation} ${probe.explanation}`.trim();
  }

  return {
    ...analysis,
    status,
    type,
    confidence,
    signals,
    explanation,
  };
}

async function analyzeWithProbe(url) {
  const analysis = analyzeUrl(url);
  const probe = await probeWebsite(analysis.url, analysis.parsed.hostname);
  return mergeAnalysis(analysis, probe);
}

// ==============================
// 🔍 SINGLE URL ANALYSIS
// ==============================
app.post("/analyze", async (req, res) => {
  const { url } = req.body;

  if (!url) {
    return res.status(400).json({ error: "URL is required" });
  }

  try {
    const analysis = await analyzeWithProbe(url);

    res.json({
      status: analysis.status,
      type: analysis.type,
      confidence: analysis.confidence,
      signals: analysis.signals,
      explanation: analysis.explanation,
      detail: analysis.detail,
      url: analysis.url,
    });
  } catch (err) {
    console.error("❌ Analysis error:", err.message);
    res.status(400).json({ error: err.message || "Analysis failed" });
  }
});

// ==============================
// 📊 BATCH ANALYSIS
// ==============================
app.post("/analyze-batch", async (req, res) => {
  const { urls } = req.body;

  if (!urls || !Array.isArray(urls)) {
    return res.status(400).json({ error: "URLs array is required" });
  }

  const results = [];

  for (const url of urls) {
    try {
      const analysis = await analyzeWithProbe(url);

      results.push({
        url: analysis.url,
        status: analysis.status,
        type: analysis.type,
        confidence: analysis.confidence,
        signals: analysis.signals,
        explanation: analysis.explanation,
        detail: analysis.detail,
        time: new Date().toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit"
        })
      });
    } catch (err) {
      console.error(`❌ Error analyzing ${url}:`, err.message);

      results.push({
        url,
        status: "Error",
        type: "Unknown",
        confidence: 0,
        signals: [],
        explanation: "Failed to analyze this URL.",
        time: new Date().toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit"
        })
      });
    }
  }

  res.json(results);
});

// ==============================
// 🚀 START SERVER
// ==============================
const PORT = globalThis.process.env.PORT || 4000;

app.listen(PORT, () => {
  console.log(`✅ Server running → http://localhost:${PORT}`);
  console.log(
    "🛡️ Heuristic analyzer with DNS reachability checks is active"
  );
});
