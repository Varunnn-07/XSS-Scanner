import { useState } from 'react';
import Dashboard from './components/Dashboard';
import LogsTable from './components/LogsTable';
import XssLab from './components/XssLab';
import './App.css';

export default function App() {
  const [refreshKey] = useState(0);
  const [activeTab, setActiveTab] = useState('lab');

  const tabs = [
    {
      id: 'lab',
      label: 'XSS Lab',
      icon: (
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          <path d="M9 12l2 2 4-4" />
        </svg>
      ),
    },
    {
      id: 'dashboard',
      label: 'Dashboard',
      icon: (
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <rect x="3" y="3" width="7" height="7" />
          <rect x="14" y="3" width="7" height="7" />
          <rect x="14" y="14" width="7" height="7" />
          <rect x="3" y="14" width="7" height="7" />
        </svg>
      ),
    },
    {
      id: 'logs',
      label: 'Logs',
      icon: (
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
          <polyline points="14 2 14 8 20 8" />
        </svg>
      ),
    },
  ];

  return (
    <div className="app">
      <header className="app-header">
        <div className="header-content">
          <div className="logo-group">
            <div className="logo-icon">
              <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </div>
            <div>
              <h1 className="logo-text">XSS<span className="logo-accent">Guard</span></h1>
              <p className="logo-sub">Vulnerable vs Secure XSS Demonstration Lab</p>
            </div>
          </div>
          <div className="header-badge">
            <span className="badge-dot" />
            Security Auditor Mode
          </div>
        </div>
      </header>

      <nav className="tab-nav">
        <div className="tab-nav-inner">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              className={`tab-btn ${activeTab === tab.id ? 'tab-active' : ''}`}
              onClick={() => setActiveTab(tab.id)}
              id={`tab-${tab.id}`}
            >
              {tab.icon}
              {tab.label}
            </button>
          ))}
        </div>
      </nav>

      <main className="app-main">
        <div className="content-container">
          {activeTab === 'lab' && (
            <div className="tab-content">
              <div className="glass-card card-section">
                <XssLab />
              </div>
            </div>
          )}

          {activeTab === 'dashboard' && (
            <div className="tab-content">
              <div className="glass-card card-section">
                <Dashboard refreshKey={refreshKey} />
              </div>
            </div>
          )}

          {activeTab === 'logs' && (
            <div className="tab-content">
              <div className="glass-card card-section">
                <LogsTable refreshKey={refreshKey} />
              </div>
            </div>
          )}
        </div>
      </main>

      <footer className="app-footer">
        <p>XSS lab with context-aware encoding, sanitization, bypass analysis, and DOM inspection.</p>
      </footer>
    </div>
  );
}
