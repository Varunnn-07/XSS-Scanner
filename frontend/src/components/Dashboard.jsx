import { useEffect, useState } from 'react';
import { fetchStats } from '../api';
import './Dashboard.css';

export default function Dashboard({ refreshKey }) {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadStats();
  }, [refreshKey]);

  async function loadStats() {
    setLoading(true);
    try {
      const data = await fetchStats();
      setStats(data);
    } catch (err) {
      console.error('Failed to load stats:', err);
    } finally {
      setLoading(false);
    }
  }

  if (loading || !stats) {
    return (
      <section className="dashboard-section" id="dashboard-section">
        <div className="section-header">
          <div className="section-icon dashboard-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/>
              <rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>
            </svg>
          </div>
          <div>
            <h2>Dashboard</h2>
            <p className="section-subtitle">Loading statistics...</p>
          </div>
        </div>
        <div className="stats-grid">
          {[1, 2, 3, 4].map(i => (
            <div key={i} className="stat-card skeleton-card">
              <div className="skeleton-line short" />
              <div className="skeleton-line long" />
            </div>
          ))}
        </div>
      </section>
    );
  }

  const safePercent = stats.total_inputs > 0
    ? Math.round((stats.total_safe / stats.total_inputs) * 100)
    : 100;
  const dangerPercent = 100 - safePercent;

  const statCards = [
    {
      label: 'Total Scans',
      value: stats.total_inputs,
      icon: (
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
        </svg>
      ),
      color: 'var(--accent-indigo)',
      bg: 'rgba(99, 102, 241, 0.1)',
    },
    {
      label: 'Safe Inputs',
      value: stats.total_safe,
      icon: (
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
          <polyline points="22 4 12 14.01 9 11.01"/>
        </svg>
      ),
      color: 'var(--status-safe)',
      bg: 'rgba(52, 211, 153, 0.1)',
    },
    {
      label: 'Threats Found',
      value: stats.total_malicious,
      icon: (
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
          <line x1="12" y1="9" x2="12" y2="13"/>
          <line x1="12" y1="17" x2="12.01" y2="17"/>
        </svg>
      ),
      color: 'var(--status-danger)',
      bg: 'rgba(248, 113, 113, 0.1)',
    },
    {
      label: 'Safety Rate',
      value: `${safePercent}%`,
      icon: (
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        </svg>
      ),
      color: 'var(--accent-cyan)',
      bg: 'rgba(34, 211, 238, 0.1)',
    },
  ];

  return (
    <section className="dashboard-section" id="dashboard-section">
      <div className="section-header">
        <div className="section-icon dashboard-icon">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/>
            <rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>
          </svg>
        </div>
        <div>
          <h2>Dashboard</h2>
          <p className="section-subtitle">Real-time threat analytics overview</p>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="stats-grid">
        {statCards.map((card, i) => (
          <div
            key={i}
            className="stat-card"
            style={{ '--card-color': card.color, '--card-bg': card.bg }}
          >
            <div className="stat-icon-wrap" style={{ background: card.bg, color: card.color }}>
              {card.icon}
            </div>
            <div className="stat-info">
              <span className="stat-value" style={{ color: card.color }}>{card.value}</span>
              <span className="stat-label">{card.label}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Progress Bar */}
      {stats.total_inputs > 0 && (
        <div className="progress-section">
          <div className="progress-labels">
            <span className="progress-label safe-label">
              <span className="dot safe-dot" /> Safe ({safePercent}%)
            </span>
            <span className="progress-label danger-label">
              <span className="dot danger-dot" /> Malicious ({dangerPercent}%)
            </span>
          </div>
          <div className="progress-bar-track">
            <div
              className="progress-bar-safe"
              style={{ width: `${safePercent}%` }}
            />
            <div
              className="progress-bar-danger"
              style={{ width: `${dangerPercent}%` }}
            />
          </div>
        </div>
      )}

      {/* Attack Type Breakdown */}
      {stats.attack_types && Object.keys(stats.attack_types).length > 0 && (
        <div className="breakdown-section">
          <h4 className="breakdown-title">Attack Type Breakdown</h4>
          <div className="breakdown-bars">
            {Object.entries(stats.attack_types)
              .sort(([, a], [, b]) => b - a)
              .map(([type, count]) => {
                const pct = Math.round((count / stats.total_inputs) * 100);
                const isNone = type === 'None';
                return (
                  <div key={type} className="breakdown-row">
                    <div className="breakdown-label">
                      <span className={`breakdown-type ${isNone ? 'type-safe' : 'type-danger'}`}>{type}</span>
                      <span className="breakdown-count">{count}</span>
                    </div>
                    <div className="breakdown-track">
                      <div
                        className={`breakdown-fill ${isNone ? 'fill-safe' : 'fill-danger'}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
          </div>
        </div>
      )}
    </section>
  );
}
