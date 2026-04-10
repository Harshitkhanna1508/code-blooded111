import { useState } from "react";

function UrlInput({ onAnalyze, loading }) {
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");

  const validate = (value) => {
    try {
      new URL(value);
      return true;
    } catch {
      return false;
    }
  };

  const handleSubmit = () => {
    if (!url.trim()) {
      setError("Please enter a URL.");
      return;
    }
    if (!validate(url)) {
      setError("Invalid URL. Make sure it starts with http:// or https://");
      return;
    }
    setError("");
    onAnalyze(url);
  };

  return (
    <div className="input-box">
      <input
        type="text"
        placeholder="https://example.com"
        value={url}
        onChange={(e) => setUrl(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && handleSubmit()}
      />
      <button onClick={handleSubmit} disabled={loading}>
        {loading ? "Analyzing..." : "Analyze"}
      </button>
      {error && <p className="error">{error}</p>}
    </div>
  );
}

export default UrlInput;