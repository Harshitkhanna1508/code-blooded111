function ResultCard({ result }) {
  const colors = {
    Safe: "#1D9E75",
    Suspicious: "#BA7517",
    Malicious: "#E24B4A",
  };

  const bgColors = {
    Safe: "#E1F5EE",
    Suspicious: "#FAEEDA",
    Malicious: "#FCEBEB",
  };

  return (
    <div className="result-card" style={{ borderColor: colors[result.status] }}>
      <div className="result-header">
        <span
          className="status-badge"
          style={{
            background: bgColors[result.status],
            color: colors[result.status],
          }}
        >
          {result.status}
        </span>
        <span className="confidence">Confidence: {result.confidence}%</span>
      </div>

      <p className="result-url">{result.url}</p>

      <div className="confidence-bar">
        <div
          className="confidence-fill"
          style={{
            width: result.confidence + "%",
            background: colors[result.status],
          }}
        />
      </div>

      <p className="reason"><strong>Why:</strong> {result.reason}</p>
    </div>
  );
}

export default ResultCard;