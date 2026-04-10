function HistoryPanel({ history }) {
  const dot = { Safe: "#1D9E75", Suspicious: "#BA7517", Malicious: "#E24B4A" };

  return (
    <div className="history">
      <h3>Scan history</h3>
      {history.map((item, i) => (
        <div key={i} className="history-item">
          <span className="dot" style={{ background: dot[item.status] }} />
          <span className="history-url">{item.url}</span>
          <span className="history-status" style={{ color: dot[item.status] }}>
            {item.status}
          </span>
          <span className="history-time">{item.time}</span>
        </div>
      ))}
    </div>
  );
}

export default HistoryPanel;