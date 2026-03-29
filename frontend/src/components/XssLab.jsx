import { useState } from 'react';
import './XssLab.css';

const EXAMPLE_PAYLOADS = [
  {
    label: 'Script tag',
    value: '<script>alert("owned")</script>',
  },
  {
    label: 'Attribute break-out',
    value: '" onmouseover="alert(document.domain)" data-x="',
  },
  {
    label: 'Image handler',
    value: '<img src=x onerror=alert(1)>',
  },
  {
    label: 'Safe formatting',
    value: '<b>Hello</b> <i>team</i> <script>alert(1)</script>',
  },
];

const BYPASS_ATTEMPTS = [
  {
    label: 'Percent encoded',
    value: '%3Cscript%3Ealert(1)%3C%2Fscript%3E',
    explanation:
      'The secure renderer never runs decodeURIComponent on attacker-controlled input. The percent signs stay data, then output encoding converts them to harmless text.',
  },
  {
    label: 'Double encoded',
    value: '%253Cscript%253Ealert(1)%253C%252Fscript%253E',
    explanation:
      'Double encoding only matters when an application repeatedly decodes input before rendering. The secure path does not do recursive decoding, so the browser never receives a live script tag.',
  },
  {
    label: 'Encoded attribute break-out',
    value: '%22%20onmouseover%3D%22alert(1)',
    explanation:
      'Context-aware attribute encoding escapes quotes before the value is inserted into the title attribute, so there is no attribute boundary escape and no event handler injection.',
  },
];

const BLOCKED_ELEMENTS = new Set([
  'script',
  'style',
  'iframe',
  'object',
  'embed',
  'svg',
  'math',
  'meta',
  'link',
  'base',
  'form',
  'input',
  'button',
  'textarea',
]);

const ALLOWED_TAGS = new Set([
  'b',
  'strong',
  'i',
  'em',
  'u',
  'code',
  'pre',
  'p',
  'br',
  'span',
  'ul',
  'ol',
  'li',
  'a',
]);

const ALLOWED_ATTRS = {
  a: new Set(['href', 'title']),
};

function encodeHtml(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function sanitizeUrl(value) {
  const trimmed = value.trim();
  if (!trimmed) {
    return 'about:blank';
  }

  try {
    const url = new URL(trimmed, 'https://demo.local');
    const protocol = url.protocol.toLowerCase();
    if (protocol === 'http:' || protocol === 'https:' || protocol === 'mailto:' || protocol === 'tel:') {
      return url.href;
    }
  } catch {
    return 'about:blank';
  }

  return 'about:blank';
}

function sanitizeHtml(value) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(`<div>${value}</div>`, 'text/html');
  const sourceRoot = doc.body.firstElementChild;

  function sanitizeNode(node) {
    if (node.nodeType === Node.TEXT_NODE) {
      return doc.createTextNode(node.textContent ?? '');
    }

    if (node.nodeType !== Node.ELEMENT_NODE) {
      return doc.createDocumentFragment();
    }

    const tagName = node.tagName.toLowerCase();

    if (BLOCKED_ELEMENTS.has(tagName)) {
      return doc.createDocumentFragment();
    }

    if (!ALLOWED_TAGS.has(tagName)) {
      const fragment = doc.createDocumentFragment();
      node.childNodes.forEach((child) => {
        fragment.appendChild(sanitizeNode(child));
      });
      return fragment;
    }

    const clean = doc.createElement(tagName);
    const allowedAttrs = ALLOWED_ATTRS[tagName] ?? new Set();

    for (const attr of node.attributes) {
      const name = attr.name.toLowerCase();
      const valueText = attr.value;

      if (name.startsWith('on')) {
        continue;
      }

      if (!allowedAttrs.has(name)) {
        continue;
      }

      if (name === 'href') {
        clean.setAttribute('href', sanitizeUrl(valueText));
        clean.setAttribute('rel', 'noopener noreferrer');
        continue;
      }

      clean.setAttribute(name, valueText);
    }

    node.childNodes.forEach((child) => {
      clean.appendChild(sanitizeNode(child));
    });

    return clean;
  }

  const output = doc.createElement('div');
  sourceRoot.childNodes.forEach((child) => {
    output.appendChild(sanitizeNode(child));
  });
  return output.innerHTML;
}

function decodeRepeatedly(value, depth = 2) {
  let current = value;

  for (let index = 0; index < depth; index += 1) {
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) {
        break;
      }
      current = decoded;
    } catch {
      break;
    }
  }

  return current;
}

function buildDocTree(html) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(html, 'text/html');

  function visit(node, depth = 0) {
    const indent = '  '.repeat(depth);

    if (node.nodeType === Node.TEXT_NODE) {
      const text = (node.textContent ?? '').trim();
      if (!text) {
        return [];
      }
      return [`${indent}"${text}"`];
    }

    if (node.nodeType !== Node.ELEMENT_NODE) {
      return [];
    }

    const tagName = node.tagName.toLowerCase();
    const attrs = Array.from(node.attributes)
      .map((attr) => `${attr.name}="${attr.value}"`)
      .join(' ');
    const line = attrs ? `${indent}<${tagName} ${attrs}>` : `${indent}<${tagName}>`;
    const lines = [line];

    node.childNodes.forEach((child) => {
      lines.push(...visit(child, depth + 1));
    });

    return lines;
  }

  const relevant = doc.body.querySelector('[data-render-root]') ?? doc.body;
  return visit(relevant).join('\n');
}

function inspectHtml(html) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(html, 'text/html');
  const issues = [];

  if (doc.querySelector('script, iframe, object, embed, svg, math')) {
    issues.push('Active executable element present');
  }

  for (const element of doc.querySelectorAll('*')) {
    for (const attr of element.getAttributeNames()) {
      const value = element.getAttribute(attr) ?? '';
      if (attr.startsWith('on')) {
        issues.push(`Inline handler detected on <${element.tagName.toLowerCase()}>`);
      }
      if ((attr === 'href' || attr === 'src') && /^\s*javascript:/i.test(value)) {
        issues.push(`JavaScript URL detected in ${attr}`);
      }
    }
  }

  return {
    safe: issues.length === 0,
    issues,
  };
}

function summarizeChanges(original, sanitized) {
  const changes = [];

  if (sanitized !== original) {
    changes.push('Unsafe markup is removed or flattened by the allowlist sanitizer.');
  }

  if (/[<>"']/.test(original)) {
    changes.push('Output encoding escapes HTML text and attribute delimiters before rendering.');
  }

  if (/%[0-9a-f]{2}/i.test(original)) {
    changes.push('Encoded payloads stay inert because the secure path does not recursively decode attacker input.');
  }

  changes.push('No secure rendering step uses eval(), new Function(), or window.location as a DOM sink.');

  return changes;
}

function buildVulnerableFrame(rawInput, mode) {
  const renderedInput = mode === 'bypass' ? decodeRepeatedly(rawInput, 2) : rawInput;

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <style>
      body {
        margin: 0;
        font-family: Arial, sans-serif;
        background: #140f14;
        color: #fee2e2;
      }
      .root {
        padding: 16px;
      }
      .label {
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #fca5a5;
      }
      .slot {
        margin-top: 12px;
        padding: 12px;
        border: 1px solid rgba(248, 113, 113, 0.45);
        background: rgba(127, 29, 29, 0.35);
      }
      img {
        margin-top: 12px;
        max-width: 100%;
      }
    </style>
  </head>
  <body>
    <section class="root" data-render-root="vulnerable">
      <div class="label">Raw HTML sink</div>
      <div class="slot">${renderedInput || '<em>Waiting for input...</em>'}</div>
      <div class="label">Attribute sink</div>
      <img
        src="https://placehold.co/240x80/1f2937/f8fafc?text=Unsafe+Attribute"
        alt="Unsafe attribute preview"
        title="${renderedInput}"
      />
    </section>
  </body>
</html>`;
}

function buildSecureFrame(rawInput, sanitized, encoded) {
  const safeTitle = encodeHtml(rawInput);
  const safeLink = sanitizeUrl(rawInput);
  const richContent = sanitized || '<span>Sanitizer removed all unsafe markup.</span>';

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <style>
      body {
        margin: 0;
        font-family: Arial, sans-serif;
        background: #0b1720;
        color: #d1fae5;
      }
      .root {
        padding: 16px;
      }
      .label {
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #6ee7b7;
      }
      .slot {
        margin-top: 12px;
        padding: 12px;
        border: 1px solid rgba(52, 211, 153, 0.35);
        background: rgba(6, 78, 59, 0.25);
      }
      .code {
        font-family: "Courier New", monospace;
        white-space: pre-wrap;
        word-break: break-word;
      }
      a {
        color: #93c5fd;
      }
      img {
        margin-top: 12px;
        max-width: 100%;
      }
    </style>
  </head>
  <body>
    <section class="root" data-render-root="secure">
      <div class="label">Encoded text sink</div>
      <div class="slot code">${encoded || 'Waiting for input...'}</div>
      <div class="label">Sanitized rich sink</div>
      <div class="slot">${richContent}</div>
      <div class="label">Safe attribute sink</div>
      <img
        src="https://placehold.co/240x80/0f172a/f8fafc?text=Safe+Attribute"
        alt="Safe attribute preview"
        title="${safeTitle}"
      />
      <div class="label">Safe URL policy</div>
      <div class="slot"><a href="${safeLink}" rel="noopener noreferrer">Resolved link target</a></div>
    </section>
  </body>
</html>`;
}

export default function XssLab() {
  const [input, setInput] = useState('<script>alert("owned")</script>');
  const [mode, setMode] = useState('standard');
  const [showSolution, setShowSolution] = useState(false);
  const [selectedBypass, setSelectedBypass] = useState(BYPASS_ATTEMPTS[1]);

  const effectiveInput = mode === 'bypass' ? selectedBypass.value : input;
  const sanitizedOutput = sanitizeHtml(effectiveInput);
  const encodedOutput = encodeHtml(effectiveInput);
  const vulnerableFrame = buildVulnerableFrame(effectiveInput, mode);
  const secureFrame = buildSecureFrame(effectiveInput, sanitizedOutput, encodedOutput);
  const vulnerableInspection = inspectHtml(vulnerableFrame);
  const secureInspection = inspectHtml(secureFrame);
  const changes = summarizeChanges(effectiveInput, sanitizedOutput);
  const vulnerableTree = buildDocTree(vulnerableFrame);
  const secureTree = buildDocTree(secureFrame);

  return (
    <section className="xss-lab">
      <div className="lab-hero">
        <div>
          <p className="eyebrow">Review, fix, and polish</p>
          <h2>Production-grade XSS lab with a real secure path</h2>
          <p className="lab-summary">
            The vulnerable view renders raw attacker input. The secure view separates concerns:
            allowlist sanitization for limited rich HTML, HTML and attribute encoding for text sinks,
            and strict URL policy checks for link targets.
          </p>
        </div>
        <div className="audit-grid">
          <div className="audit-card">
            <span className="audit-label">Context-aware encoding</span>
            <strong>HTML and attribute sinks covered</strong>
          </div>
          <div className="audit-card">
            <span className="audit-label">DOM-based XSS audit</span>
            <strong>No eval or location-driven sinks</strong>
          </div>
        </div>
      </div>

      <div className="lab-controls">
        <div className="control-panel">
          <div className="control-header">
            <h3>Payload input</h3>
            <div className="mode-toggle" role="tablist" aria-label="Lab mode">
              <button
                type="button"
                className={`mode-btn ${mode === 'standard' ? 'mode-btn-active' : ''}`}
                onClick={() => setMode('standard')}
              >
                Standard mode
              </button>
              <button
                type="button"
                className={`mode-btn ${mode === 'bypass' ? 'mode-btn-active' : ''}`}
                onClick={() => setMode('bypass')}
              >
                Bypass attempt
              </button>
            </div>
          </div>

          {mode === 'standard' ? (
            <>
              <textarea
                value={input}
                onChange={(event) => setInput(event.target.value)}
                rows={6}
                className="lab-textarea"
                spellCheck={false}
              />
              <div className="chip-row">
                {EXAMPLE_PAYLOADS.map((payload) => (
                  <button
                    key={payload.label}
                    type="button"
                    className="payload-chip"
                    onClick={() => setInput(payload.value)}
                  >
                    {payload.label}
                  </button>
                ))}
              </div>
            </>
          ) : (
            <div className="bypass-panel">
              <div className="chip-row">
                {BYPASS_ATTEMPTS.map((attempt) => (
                  <button
                    key={attempt.label}
                    type="button"
                    className={`payload-chip ${selectedBypass.label === attempt.label ? 'payload-chip-active' : ''}`}
                    onClick={() => setSelectedBypass(attempt)}
                  >
                    {attempt.label}
                  </button>
                ))}
              </div>
              <div className="bypass-preview">
                <span className="bypass-label">Current attempt</span>
                <code>{selectedBypass.value}</code>
              </div>
              <button
                type="button"
                className="solution-toggle"
                onClick={() => setShowSolution((current) => !current)}
              >
                {showSolution ? 'Hide solution' : 'Show solution'}
              </button>
              {showSolution && (
                <div className="solution-card">
                  <h4>Why the bypass fails</h4>
                  <p>{selectedBypass.explanation}</p>
                  <ul>
                    <li>Encoded input is not recursively decoded before rendering.</li>
                    <li>HTML text is encoded instead of inserted with raw HTML.</li>
                    <li>Attribute values are escaped so quote-based breakouts do not happen.</li>
                    <li>Sanitized rich HTML removes scripts, event handlers, and unsafe URL schemes.</li>
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="comparison-panel">
          <h3>Comparison engine</h3>
          <table className="transform-table">
            <tbody>
              <tr>
                <th scope="row">Original input</th>
                <td><code>{effectiveInput || '(empty)'}</code></td>
              </tr>
              <tr>
                <th scope="row">Sanitized output</th>
                <td><code>{sanitizedOutput || '(all unsafe markup removed)'}</code></td>
              </tr>
              <tr>
                <th scope="row">Encoded output</th>
                <td><code>{encodedOutput || '(empty)'}</code></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className="render-grid">
        <article className="render-card render-card-danger">
          <div className="render-header">
            <div>
              <p className="render-label">Vulnerable view</p>
              <h3>Raw HTML and raw attribute insertion</h3>
            </div>
            <span className={`security-badge ${vulnerableInspection.safe ? 'security-badge-safe' : 'security-badge-danger'}`}>
              {vulnerableInspection.safe ? 'No active sink found' : 'Exploit path present'}
            </span>
          </div>
          <iframe
            title="Vulnerable view"
            className="render-frame"
            sandbox="allow-scripts"
            srcDoc={vulnerableFrame}
          />
          <div className="issue-list">
            {(vulnerableInspection.issues.length > 0 ? vulnerableInspection.issues : ['This payload does not activate a sink, but the rendering pattern remains unsafe.']).map((issue) => (
              <p key={issue}>{issue}</p>
            ))}
          </div>
        </article>

        <article className="render-card render-card-safe">
          <div className="render-header">
            <div>
              <p className="render-label">Secure view</p>
              <h3>Encoded output plus allowlist sanitization</h3>
            </div>
            <span className={`security-badge ${secureInspection.safe ? 'security-badge-safe' : 'security-badge-danger'}`}>
              {secureInspection.safe ? 'Hardened' : 'Needs review'}
            </span>
          </div>
          <iframe
            title="Secure view"
            className="render-frame"
            sandbox=""
            srcDoc={secureFrame}
          />
          <div className="issue-list">
            {(secureInspection.issues.length > 0 ? secureInspection.issues : ['No script tags, event handlers, javascript: URLs, eval(), or location-based sinks are present in the secure renderer.']).map((issue) => (
              <p key={issue}>{issue}</p>
            ))}
          </div>
        </article>
      </div>

      <div className="inspector-grid">
        <section className="inspector-card">
          <div className="inspector-header">
            <h3>Live DOM inspector: vulnerable</h3>
            <span>{mode === 'bypass' ? 'Decoded before render' : 'Rendered as entered'}</span>
          </div>
          <pre>{vulnerableTree}</pre>
        </section>
        <section className="inspector-card">
          <div className="inspector-header">
            <h3>Live DOM inspector: secure</h3>
            <span>Sanitized and encoded</span>
          </div>
          <pre>{secureTree}</pre>
        </section>
      </div>

      <div className="developer-log">
        <h3>Developer&apos;s log</h3>
        <ul>
          {changes.map((change) => (
            <li key={change}>{change}</li>
          ))}
          <li>Secure attribute rendering uses dedicated escaping instead of relying on generic tag-level encoding.</li>
          <li>The bypass challenge demonstrates why encoded payloads fail without dangerous decode-and-render behavior.</li>
          <li>The DOM inspector parses the exact frame documents so the tree reflects browser interpretation rather than raw strings.</li>
        </ul>
      </div>
    </section>
  );
}
