import './ResultDisplay.css';

export default function ResultDisplay({ result }) {
  if (!result) return null;

  const isSafe = result.status === 'safe';
  const statusClass = isSafe ? 'result-safe' : 'result-danger';

  const riskColors = {
    critical: 'var(--risk-critical)',
    high: 'var(--risk-high)',
    medium: 'var(--risk-medium)',
    low: 'var(--risk-low)',
    none: 'var(--risk-none)',
  };

  return (
    <section className={`result-display ${statusClass}`} id="result-section">
      {/* Status Banner */}
      <div className="result-banner">
        <div className="result-status-icon">
          {isSafe ? (
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
              <polyline points="22 4 12 14.01 9 11.01"/>
            </svg>
          ) : (
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
              <line x1="12" y1="9" x2="12" y2="13"/>
              <line x1="12" y1="17" x2="12.01" y2="17"/>
            </svg>
          )}
        </div>
        <div>
          <h3 className="result-status-text">
            {isSafe ? 'Input is Safe' : 'XSS Threat Detected'}
          </h3>
          <p className="result-status-sub">
            {isSafe
              ? 'No malicious patterns were found in the input'
              : `Attack classified as ${result.attack_type}`}
          </p>
        </div>
      </div>

      {/* Details Grid */}
      <div className="result-grid">
        {/* Attack Type */}
        <div className="result-detail-card">
          <span className="detail-label">Attack Type</span>
          <span className="detail-value">{result.attack_type}</span>
        </div>

        {/* Risk Level */}
        <div className="result-detail-card">
          <span className="detail-label">Risk Level</span>
          <span
            className="detail-value risk-badge"
            style={{
              color: riskColors[result.risk_level] || riskColors.none,
              borderColor: riskColors[result.risk_level] || riskColors.none,
            }}
          >
            {result.risk_level.toUpperCase()}
          </span>
        </div>

        {/* Status */}
        <div className="result-detail-card">
          <span className="detail-label">Status</span>
          <span className={`detail-value status-badge ${isSafe ? 'badge-safe' : 'badge-danger'}`}>
            {result.status.toUpperCase()}
          </span>
        </div>
      </div>

      {/* Matched Patterns */}
      {result.matched_patterns && result.matched_patterns.length > 0 && (
        <div className="result-patterns">
          <h4>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
            Matched Patterns ({result.matched_patterns.length})
          </h4>
          <div className="patterns-list">
            {result.matched_patterns.map((p, i) => (
              <code key={i} className="pattern-tag">{p}</code>
            ))}
          </div>
        </div>
      )}

      {/* Sanitized Output */}
      <div className="result-sanitized">
        <h4>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          </svg>
          Sanitized Output
        </h4>
        <pre className="sanitized-output">{result.sanitized_output}</pre>
      </div>

      {/* Changes Made */}
      {result.changes_made && result.changes_made.length > 0 && (
        <div className="result-changes">
          <h4>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <polyline points="9 11 12 14 22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>
            </svg>
            Actions Taken
          </h4>
          <ul className="changes-list">
            {result.changes_made.map((c, i) => (
              <li key={i}>{c}</li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
