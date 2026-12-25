
import { useState } from "react";
import "./App.css";

const API_BASE = (
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

function formatChangeValue(value) {
  if (value === null || value === undefined) return "Not present";
  return typeof value === "string" ? value : JSON.stringify(value);
}

function App() {
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [verifyLoading, setVerifyLoading] = useState(false);
const [verifyResult, setVerifyResult] = useState(null);
  const [captureVerifyLoading, setCaptureVerifyLoading] = useState(false);
  const [captureVerifyResult, setCaptureVerifyResult] = useState(null);
  const [activeView, setActiveView] = useState("Dashboard");

  async function analyzeDomain(event) {
    event.preventDefault();

    const cleanDomain = domain.trim();

    const normalizedDomain = cleanDomain
  .replace(/^https?:\/\//i, "")
  .replace(/\/.*$/, "")
  .replace(/:\d+$/, "")
  .replace(/\.$/, "")
  .toLowerCase();

const domainPattern =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

if (!domainPattern.test(normalizedDomain)) {
  setError("Please enter a valid domain, e.g. example.com");
  return;
}

    if (!cleanDomain) {
      setError("Please enter a domain name.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);
    setCaptureVerifyResult(null);
    setActiveView("Dashboard");

    try {
      const response = await fetch(
        `${API_BASE}/analyze?domain=${encodeURIComponent(normalizedDomain)}`
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          typeof data.detail === "string"
            ? data.detail
            : "Domain analysis failed."
        );
      }

      if (!data || typeof data !== "object" || !data.evidence) {
        throw new Error("Backend returned an unexpected response.");
      }

      setResult(data);
    } catch (err) {
      setError(
        err.message === "Failed to fetch"
          ? "Backend se connection nahi ho raha. Check karo ki FastAPI server running hai."
          : err.message || "Analysis failed. Please try again."
      );
    } finally {
      setLoading(false);
    }
  }

  const evidence = result?.evidence || {};
  const dns = evidence.dns_records || {};
  const rdap = evidence.rdap || {};
  const headers = evidence.http_headers || {};
  const webCapture = headers.web_capture || {};
  const subdomains = evidence.subdomains || [];
  const waf = evidence.waf_detection || {};
  
const wafProviders = Array.isArray(waf?.waf)
  ? waf.waf
      .flat(Infinity)
      .filter(
        (item) =>
          typeof item === "string" &&
          !item.startsWith("http://") &&
          !item.startsWith("https://") &&
          !item.includes("SELECT+") &&
          !item.includes("<script")
      )
  : [];

  const storage = result?.storage || {};
  const report = result?.report || {};
  const changeAnalysis = result?.change_analysis || {};
  const changeSummary = changeAnalysis.summary || {};
  const currentEvidenceFile = storage.file?.split(/[\\/]/).pop();

  const dnsCount = ["A", "NS", "MX", "TXT"].reduce(
    (total, type) => total + (Array.isArray(dns[type]) ? dns[type].length : 0),
    0
  );
 const subdomainCount = Array.isArray(subdomains)
  ? subdomains.length
  : Array.isArray(subdomains?.subdomains)
    ? subdomains.subdomains.length
    : Number(subdomains?.count) || 0;
  const headerCount = Object.keys(
  headers?.headers || headers
).length;

  const integrityStatus =
    storage?.chain_of_custody?.integrity_status ||
    storage?.integrity_status ||
    (storage?.sha256 ? "Hash generated" : "Unavailable");

  const reportPath =
    typeof report === "string"
      ? report
      : report?.report_file ||
        report?.path ||
        report?.file ||
        report?.report_path ||
        "";

  const evidenceSections = [
    ["DNS RECORDS", dns],
    ["RDAP INFORMATION", rdap],
    ["HTTP HEADERS", headers],
    ["SUBDOMAINS", subdomains],
    [
  "WAF / CDN FINGERPRINTING",
  {
    detected: waf?.detected ?? false,
    providers: wafProviders,
    status: waf?.status ?? "Detection result unavailable",
  },
],
    ["STORAGE METADATA", storage],
  ];

  function downloadReport() {
    if (!reportPath) {
      setError("PDF report path response mein nahi mila.");
      return;
    }

    const url = new URL(`${API_BASE}/download-report`);
    url.searchParams.set("path", reportPath);
    window.open(url.toString(), "_blank", "noopener,noreferrer");
  }
  
async function verifyIntegrity() {
  const evidencePath = storage?.file;
  const expectedHash = storage?.sha256;

  if (!evidencePath || !expectedHash) {
    setError("Evidence file path ya SHA-256 hash nahi mila.");
    return;
  }

  setVerifyLoading(true);
  setVerifyResult(null);
  setError("");

  try {
    const url = new URL(`${API_BASE}/verify-evidence`);
    url.searchParams.set("path", evidencePath);
    url.searchParams.set("expected_sha256", expectedHash);

    const response = await fetch(url.toString());
    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "Verification failed.");
    }

    setVerifyResult(data);
  } catch (err) {
    setError(err.message || "Could not verify evidence integrity.");
  } finally {
    setVerifyLoading(false);
  }
}

  async function verifyWebCapture() {
    if (!webCapture.filename || !webCapture.sha256) {
      setError("Capture filename or SHA-256 hash is missing.");
      return;
    }

    setCaptureVerifyLoading(true);
    setCaptureVerifyResult(null);
    setError("");

    try {
      const url = new URL(`${API_BASE}/verify-web-capture`);
      url.searchParams.set("filename", webCapture.filename);
      url.searchParams.set("expected_sha256", webCapture.sha256);

      const response = await fetch(url.toString());
      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Capture verification failed.");
      }

      setCaptureVerifyResult(data);
    } catch (err) {
      setError(err.message || "Could not verify capture integrity.");
    } finally {
      setCaptureVerifyLoading(false);
    }
  }


  async function copyEvidence() {
    try {
      await navigator.clipboard.writeText(
        JSON.stringify(result, null, 2)
      );
    } catch {
      setError("Clipboard access nahi hua. Browser permission check karo.");
    }
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">◈</div>
          <div>
            <h2>
              OSINT<span>LAB</span>
            </h2>
            <p>PASSIVE RECONNAISSANCE TOOLKIT</p>
          </div>
        </div>

        <p className="nav-label">WORKSPACE</p>

        {[
          ["Dashboard", "◫"],
          ["Domain Analysis", "⌕"],
          ["Evidence Reports", "▤"],
        ].map(([label, symbol]) => (
          <button
            type="button"
            key={label}
            className={`nav-item ${activeView === label ? "active" : ""}`}
            onClick={() => {
              setActiveView(label);
              if (label === "Domain Analysis") {
                document
                  .getElementById("investigation")
                  ?.scrollIntoView({ behavior: "smooth" });
              } else if (label === "Evidence Reports" && result) {
                document
                  .getElementById("evidence-reports")
                  ?.scrollIntoView({ behavior: "smooth" });
              } else {
                window.scrollTo({ top: 0, behavior: "smooth" });
              }
            }}
          >
            {symbol} &nbsp; {label}
          </button>
        ))}

        <div className="sidebar-bottom">
          <div>
            <span className="status-dot" />
            Passive OSINT Engine
          </div>
          <small>Local workspace</small>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <p className="eyebrow">INTELLIGENCE / WORKSPACE</p>
            <h1>OSINT Dashboard</h1>
          </div>

          <div className="backend-status">
            <span className="status-dot" />
            API Workspace
          </div>
        </header>

        <section className="welcome">
          <div>
            <p className="eyebrow">PASSIVE RECONNAISSANCE</p>
            <h2>Investigate a domain.</h2>
            <p>
              Collect, organize and preserve publicly available domain
              evidence.
            </p>
          </div>
          <div className="welcome-symbol">◎</div>
        </section>

        <section className="panel search-panel" id="investigation">
          <div className="section-heading">
            <div>
              <h3>New investigation</h3>
              <p>Enter a domain to begin evidence collection.</p>
            </div>
            <span className="tag">DOMAIN LOOKUP</span>
          </div>

          <form onSubmit={analyzeDomain} className="search-form">
            <span className="search-icon">⌕</span>
            <input
              type="text"
              value={domain}
              onChange={(event) => setDomain(event.target.value)}
              placeholder="example.com"
              aria-label="Domain name"
              autoComplete="url"
            />
            <button type="submit" disabled={loading}>
              {loading ? "Analyzing..." : "Analyze domain →"}
            </button>
          </form>

          <p className="helper-text">
            Investigate only domains you own or are authorized to assess.
          </p>

          {loading && (
            <div className="loading-message" role="status">
              Collecting evidence. Some external lookups may take time...
            </div>
          )}

          {error && (
            <div className="error-message" role="alert">
              {error}
            </div>
          )}
        </section>

        {result && (
          <>
            <section className="result-banner">
              <div>
                <p className="eyebrow">INVESTIGATION COMPLETE</p>
                <h2>{result.domain || domain}</h2>
                <p>Evidence collection response received from backend.</p>
              </div>
              <span className="tag success">● RESULTS RECEIVED</span>
            </section>

            <section className="panel change-panel" id="change-intelligence">
              <div className="section-heading">
                <div>
                  <p className="eyebrow">SNAPSHOT COMPARISON</p>
                  <h3>Change intelligence</h3>
                  <p>Evidence changes between the latest two scans of this domain.</p>
                </div>
                <span className="tag">
                  {changeAnalysis.has_baseline ? "PREVIOUS SCAN FOUND" : "BASELINE CREATED"}
                </span>
              </div>

              {!changeAnalysis.has_baseline ? (
                <>
                  <div className="baseline-note">
                    This scan is the baseline. Analyze this domain again to see what changed.
                  </div>
                  {currentEvidenceFile && (
                    <div className="snapshot-links baseline-snapshot">
                      <span>Current snapshot: <code>{currentEvidenceFile}</code></span>
                      <a
                        href={`${API_BASE}/download-evidence?filename=${encodeURIComponent(currentEvidenceFile)}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Download current JSON
                      </a>
                    </div>
                  )}
                </>
              ) : (
                <>
                  <div className="snapshot-links">
                    <span>
                      Previous: <code>{changeAnalysis.previous_scan?.file}</code>
                      {changeAnalysis.previous_scan?.collected_at && (
                        <> · {changeAnalysis.previous_scan.collected_at}</>
                      )}
                    </span>
                    <a
                      href={`${API_BASE}/download-evidence?filename=${encodeURIComponent(changeAnalysis.previous_scan?.file || "")}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Download previous JSON
                    </a>
                    {currentEvidenceFile && (
                      <a
                        href={`${API_BASE}/download-evidence?filename=${encodeURIComponent(currentEvidenceFile)}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Download current JSON
                      </a>
                    )}
                    {currentEvidenceFile && (
                      <span>
                        Current: <code>{currentEvidenceFile}</code>
                        {storage.collected_at && <> · {storage.collected_at}</>}
                      </span>
                    )}
                  </div>

                  <div className="change-summary">
                    <span className="added">{changeSummary.added || 0} added</span>
                    <span className="removed">{changeSummary.removed || 0} removed</span>
                    <span className="changed">{changeSummary.changed || 0} changed</span>
                  </div>

                  {changeAnalysis.unavailable_sources?.length > 0 && (
                    <p className="source-note">
                      Not compared because at least one scan reported a lookup error: {" "}
                      {changeAnalysis.unavailable_sources
                        .map(({ name, status }) => `${name} (${status})`)
                        .join(", ")}
                    </p>
                  )}

                  {changeAnalysis.changes?.length ? (
                    <div className="change-list">
                      {changeAnalysis.changes.map((change, index) => (
                        <article
                          className={`change-item ${change.type}`}
                          key={`${change.field}-${change.type}-${index}`}
                        >
                          <div className="change-item-heading">
                            <span className={`change-type ${change.type}`}>
                              {change.type}
                            </span>
                            <code>{change.field}</code>
                          </div>
                          <div className="change-values">
                            <div>
                              <span>Before</span>
                              <code>{formatChangeValue(change.before)}</code>
                            </div>
                            <div>
                              <span>After</span>
                              <code>{formatChangeValue(change.after)}</code>
                            </div>
                          </div>
                        </article>
                      ))}
                    </div>
                  ) : (
                    <div className="baseline-note">
                      No differences found in the sources that were successfully collected.
                    </div>
                  )}
                </>
              )}
            </section>

            <section className="stats-grid">
              <div className="stat-card">
                <span>DNS RECORDS</span>
                <strong>{dnsCount}</strong>
                <p>Records collected</p>
              </div>

              <div className="stat-card">
                <span>SUBDOMAINS</span>
                <strong>{subdomainCount}</strong>
                <p>Discovered hostnames</p>
              </div>

              <div className="stat-card">
                <span>HTTP HEADERS</span>
                <strong>{headerCount}</strong>
                <p>Header fields collected</p>
              </div>

              <div className="stat-card">
                <span>EVIDENCE INTEGRITY</span>
                <strong>
                  {String(integrityStatus).toLowerCase() === "verified"
                    ? "Verified"
                    : String(integrityStatus)}
                </strong>
                <p>Stored evidence status</p>
              </div>
            </section>

            <section className="panel results-panel" id="evidence-reports">
              <div className="section-heading">
                <div>
                  <h3>Collected evidence</h3>
                  <p>Evidence returned by the analysis API.</p>
                </div>

                <button
                  type="button"
                  className="secondary-button"
                  onClick={copyEvidence}
                >
                  Copy JSON
                </button>
              </div>

              <section className="web-capture-card" aria-labelledby="web-capture-title">
                <div className="web-capture-heading">
                  <div>
                    <h4 id="web-capture-title">Web evidence capture</h4>
                    <p>
                      {webCapture.status === "captured"
                        ? "The root page response was saved with a SHA-256 digest."
                        : webCapture.status === "too_large"
                          ? "The response exceeded the capture size limit and was not saved."
                          : "The root page response could not be saved."}
                    </p>
                  </div>
                  <span className={`tag ${webCapture.status === "captured" ? "success" : ""}`}>
                    {(webCapture.status || "unavailable").replaceAll("_", " ").toUpperCase()}
                  </span>
                </div>
                {webCapture.requested_url && (
                  <p className="web-capture-url">
                    Requested: <code>{webCapture.requested_url}</code>
                  </p>
                )}
                {webCapture.final_url && webCapture.final_url !== webCapture.requested_url && (
                  <p className="web-capture-url">
                    Final: <code>{webCapture.final_url}</code>
                  </p>
                )}
                {webCapture.status === "captured" && (
                  <>
                    <p className="web-capture-meta">
                      Captured {webCapture.captured_at} · {webCapture.size_bytes} bytes
                    </p>
                    <p className="web-capture-hash">SHA-256: <code>{webCapture.sha256}</code></p>
                    <a
                      className="web-capture-download"
                      href={`${API_BASE}/download-web-capture?filename=${encodeURIComponent(webCapture.filename)}`}
                    >
                      Download captured response
                    </a>
                    <div className="web-capture-actions">
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={verifyWebCapture}
                        disabled={captureVerifyLoading}
                      >
                        {captureVerifyLoading ? "Checking capture..." : "Verify Capture"}
                      </button>
                      {captureVerifyResult && (
                        <p className={`capture-verification ${captureVerifyResult.verified ? "verified" : "mismatch"}`}>
                          Capture integrity: <strong>{captureVerifyResult.integrity_status.toUpperCase()}</strong>
                        </p>
                      )}
                    </div>
                  </>
                )}
                {(webCapture.message || (headers.status === "error" && headers.message)) && (
                  <p className="source-note">
                    {webCapture.message || headers.message}
                  </p>
                )}
              </section>

              <div className="evidence-grid">
                {evidenceSections.map(([title, value]) => (
                  <div className="evidence-card" key={title}>
                    <h4>{title}</h4>
                    <pre>{JSON.stringify(value, null, 2)}</pre>
                  </div>
                ))}
              </div>

              <div className="report-row">
                <div>
                  <h4>PDF Evidence Report</h4>
                  <p>
                    {reportPath
                      ? "Your report has been generated."
                      : "Report path was not returned by the backend."}
                  </p>
                  
<button
  type="button"
  className="secondary-button"
  onClick={verifyIntegrity}
  disabled={verifyLoading}
>
  {verifyLoading ? "Verifying..." : "Verify Integrity"}
</button>

{verifyResult && (
  <p>
    Integrity Status:{" "}
    <strong>
      {verifyResult.verified ? "VERIFIED ✓" : "MISMATCH ✗"}
    </strong>
  </p>
)}

                  {storage.sha256 && (
                    <p className="hash-text">
                      SHA-256: {storage.sha256}
                    </p>
                  )}
                </div>

                {reportPath ? (
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={downloadReport}
                  >
                    Download PDF ↓
                  </button>
                ) : (
                  <span className="tag">PATH UNAVAILABLE</span>
                )}
              </div>
            </section>
          </>
        )}

        {!result && !loading && (
          <section className="empty-state">
            <div className="empty-icon">⌕</div>
            <h3>Your investigations will appear here</h3>
            <p>
              Start with a domain above to view DNS, registration details,
              subdomains, integrity metadata and report information.
            </p>
          </section>
        )}

        <footer>
          <span>OSINT LAB · Evidence Generator</span>
          <span>For authorized research and educational use</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
