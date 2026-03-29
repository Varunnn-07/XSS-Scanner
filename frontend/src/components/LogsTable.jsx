import { useEffect, useState } from 'react';
import { fetchLogs, clearLogs } from '../api';
import './LogsTable.css';

export default function LogsTable({ refreshKey }) {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [clearing, setClearing] = useState(false);

  useEffect(() => {
    loadLogs();
  }, [refreshKey]);

  async function loadLogs() {
    setLoading(true);
    try {
      const data = await fetchLogs(30);
      setLogs(data);
    } catch (err) {
      console.error('Failed to load logs:', err);
    } finally {
      setLoading(false);
    }
  }

  async function handleClear() {
    if (!window.confirm('Clear all logs? This cannot be undone.')) return;
    setClearing(true);
    try {
      await clearLogs();
      setLogs([]);
    } catch (err) {
      console.error('Failed to clear logs:', err);
    } finally {
      setClearing(false);
    }
  }

  function formatTime(ts) {
    try {
      const d = new Date(ts);
      return d.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return ts;
    }
  }

  function truncate(str, len = 60) {
    if (str.length <= len) return str;
    return str.slice(0, len) + '…';
  }

  const riskClass = (level) => {
    const map = { critical: 'risk-critical', high: 'risk-high', medium: 'risk-medium', low: 'risk-low' };
    return map[level] || 'risk-none';
  };

  return (
    <section className="logs-section" id="logs-section">
      <div className="section-header">
        <div className="section-icon logs-icon">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
            <polyline points="14 2 14 8 20 8"/>
            <line x1="16" y1="13" x2="8" y2="13"/>
            <line x1="16" y1="17" x2="8" y2="17"/>
            <polyline points="10 9 9 9 8 9"/>
          </svg>
        </div>
        <div>
          <h2>Analysis Logs</h2>
          <p className="section-subtitle">{logs.length} recent entries</p>
        </div>
        {logs.length > 0 && (
          <button
            className="clear-btn"
            onClick={handleClear}
            disabled={clearing}
            id="clear-logs-button"
          >
            {clearing ? 'Clearing...' : 'Clear Logs'}
          </button>
        )}
      </div>

      {loading ? (
        <div className="logs-loading">
          {[1, 2, 3].map(i => (
            <div key={i} className="skeleton-row">
              <div className="skeleton-line long" />
            </div>
          ))}
        </div>
      ) : logs.length === 0 ? (
        <div className="logs-empty">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1" className="empty-icon">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
            <polyline points="14 2 14 8 20 8"/>
          </svg>
          <p>No analysis logs yet</p>
          <span>Submit some input above to get started</span>
        </div>
      ) : (
        <div className="logs-table-wrapper">
          <table className="logs-table" id="logs-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Input</th>
                <th>Status</th>
                <th>Attack Type</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((log, i) => (
                <tr key={log.id || i} className={`log-row ${log.status === 'malicious' ? 'row-danger' : 'row-safe'}`}>
                  <td className="log-id">{log.id}</td>
                  <td className="log-time">{formatTime(log.timestamp)}</td>
                  <td className="log-input" title={log.input}>
                    <code>{truncate(log.input)}</code>
                  </td>
                  <td>
                    <span className={`status-pill ${log.status === 'safe' ? 'pill-safe' : 'pill-danger'}`}>
                      {log.status}
                    </span>
                  </td>
                  <td className="log-attack">{log.attack_type}</td>
                  <td>
                    <span className={`risk-pill ${riskClass(log.risk_level)}`}>
                      {log.risk_level}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
