import { useEffect, useRef, useState } from "react";

import {
  ShieldCheck, ScanLine, UploadCloud, Globe,
  WifiOff, Cpu, History, FileText, LayoutDashboard,
  ChartNoAxesCombined, Search, LoaderCircle
} from "lucide-react";

import {
  BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, Cell, ReferenceLine
} from "recharts";

import { checkHealth, scanFile } from "./services/api";
import ScanHistory from "./ScanHistory";

const metrics = [
  ["Accuracy", "90.48%"],
  ["Precision", "91.63%"],
  ["Recall", "89.10%"],
  ["F1 Score", "90.35%"]
];

const colors = {
  Low: "#4ade80",
  Medium: "#facc15",
  High: "#fb923c",
  Critical: "#f87171",
  Unknown: "#94a3b8"
};

export default function App() {
  const [page, setPage] = useState("scanner");
  const [online, setOnline] = useState(false);
  const [file, setFile] = useState(null);
  const [offline, setOffline] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [drag, setDrag] = useState(false);

  const input = useRef(null);

  useEffect(() => {
    async function health() {
      try {
        const response = await checkHealth();
        setOnline(response.status === "healthy");
      } catch {
        setOnline(false);
      }
    }

    health();

    const timer = setInterval(health, 15000);

    return () => clearInterval(timer);
  }, []);

  function select(f) {
    if (!f || busy) return;

    setResult(null);
    setError("");
    setFile(null);
    setSearch("");

    if (!f.size || f.size > 32 * 1024 * 1024) {
      setError("Select a nonempty file no larger than 32 MB.");
      return;
    }

    setFile(f);
  }

  async function scan() {
    if (!file || busy) return;

    setBusy(true);
    setError("");
    setResult(null);
    setSearch("");

    try {
      const response = await scanFile(file, offline);
      setResult(response);
    } catch (e) {
      const detail =
        e && e.response && e.response.data
          ? e.response.data.detail
          : null;

      setError(
        typeof detail === "string"
          ? detail
          : "Scan failed. Check backend connection."
      );
    } finally {
      setBusy(false);
    }
  }

  function viewRecord(record) {
    setResult(record);
    setFile(null);
    setSearch("");
    setError("");
    setPage("scanner");

    requestAnimationFrame(() => {
      const section = document.getElementById("analytics");

      if (section) {
        section.scrollIntoView({ behavior: "smooth" });
      }
    });
  }

  const ml = result ? result.ml_analysis : null;
  const vt = result ? result.virustotal_analysis : null;

  const risk =
    result && result.assessment
      ? result.assessment.risk_level
      : "Unknown";

  const color = colors[risk] || colors.Unknown;

  const chart = (
    ml && ml.indicators ? ml.indicators : []
  ).map(x => ({
    ...x,
    name: x.feature.replaceAll("_", " ")
  }));

  const engines = Object.values(
    vt && vt.engine_results ? vt.engine_results : {}
  ).filter(x =>
    `${x.engine_name} ${x.category} ${x.result || ""}`
      .toLowerCase()
      .includes(search.toLowerCase())
  );

  const total = [
    "malicious",
    "suspicious",
    "harmless",
    "undetected"
  ].reduce((n, k) => n + (vt ? vt[k] || 0 : 0), 0);

  return (
    <div className="min-h-screen bg-[#090e17] text-slate-200">

      {/* SIDEBAR */}

      <aside className="hidden md:flex fixed inset-y-0 left-0 w-60 flex-col border-r border-slate-800 bg-[#0c1320] p-5">

        <div className="flex items-center gap-3 mb-12">
          <ShieldCheck size={36} className="text-cyan-400" />

          <div>
            <h1 className="text-xl font-bold">
              SentinelX
            </h1>

            <p className="text-xs text-slate-500">
              Threat Intelligence
            </p>
          </div>
        </div>

        <p className="text-xs text-slate-500 mb-4">
          WORKSPACE
        </p>

        <nav className="space-y-2">

          <a
            href="#overview"
            onClick={() => setPage("scanner")}
            className="nav-item"
          >
            <LayoutDashboard size={19} />
            Overview
          </a>

          <a
            href="#scanner"
            onClick={() => setPage("scanner")}
            className={
              "nav-item " +
              (page === "scanner" ? "active" : "")
            }
          >
            <ScanLine size={19} />
            File Scanner
          </a>

          <a
            href="#analytics"
            onClick={() => setPage("scanner")}
            className="nav-item"
          >
            <ChartNoAxesCombined size={19} />
            Analytics
          </a>

          <button
            disabled={busy}
            onClick={() => setPage("history")}
            className={
              "nav-item w-full " +
              (page === "history" ? "active" : "")
            }
          >
            <History size={19} />
            History
          </button>

          <div className="nav-item opacity-40">
            <FileText size={19} />
            Reports

            <span className="ml-auto text-xs">
              Soon
            </span>
          </div>

        </nav>

        <div className="mt-auto panel text-sm">

          <div className="flex gap-2 items-center">
            <Cpu size={18} className="text-cyan-400" />
            LightGBM V2
          </div>

          <p className="text-xs text-slate-500 mt-2">
            23 static features
          </p>

          <p className="text-xs text-slate-500">
            SHAP explainability enabled
          </p>

        </div>
      </aside>

      {/* MAIN WORKSPACE */}

      <main className="md:ml-60 p-5 lg:p-8">

        <header className="flex justify-between items-center gap-4 mb-8">

          <div>
            <h2 className="text-2xl font-bold">
              {page === "history"
                ? "Scan History"
                : "Threat Analysis"}
            </h2>

            <p className="text-sm text-slate-500">
              Explainable AI malware detection
            </p>
          </div>

          <div
            className={
              online
                ? "flex items-center gap-2 text-sm text-green-400"
                : "flex items-center gap-2 text-sm text-red-400"
            }
          >
            <span className="h-2 w-2 rounded-full bg-current" />

            {online ? "System online" : "Backend offline"}
          </div>

        </header>

        {/* MOBILE NAVIGATION */}

        <div className="flex gap-3 mb-4 md:hidden">

          <button
            className="mode-button"
            onClick={() => setPage("scanner")}
          >
            Scanner
          </button>

          <button
            disabled={busy}
            className="mode-button"
            onClick={() => setPage("history")}
          >
            History
          </button>

        </div>

        {/* HISTORY PAGE */}

        {page === "history" ? (

          <ScanHistory onView={viewRecord} />

        ) : (

          <>

            {/* MODEL PERFORMANCE */}

            <section
              id="overview"
              className="grid grid-cols-2 xl:grid-cols-4 gap-4 mb-8"
            >

              {metrics.map(([label, value]) => (

                <div className="panel" key={label}>

                  <p className="text-sm text-slate-400">
                    {label}
                  </p>

                  <h3 className="text-3xl font-bold mt-2">
                    {value}
                  </h3>

                  <p className="text-xs text-cyan-500 mt-2">
                    EMBER held-out test
                  </p>

                </div>

              ))}

            </section>

            {/* FILE SCANNER */}

            <section id="scanner" className="panel mb-8">

              <div className="flex justify-between items-center flex-wrap gap-3 mb-6">

                <h3 className="text-lg font-semibold">
                  File Scanner
                </h3>

                <div className="flex bg-slate-950 rounded-lg p-1">

                  <button
                    disabled={busy}
                    onClick={() => setOffline(false)}
                    className={
                      "mode-button " +
                      (!offline ? "selected" : "")
                    }
                  >
                    <Globe size={16} />
                    Hybrid
                  </button>

                  <button
                    disabled={busy}
                    onClick={() => setOffline(true)}
                    className={
                      "mode-button " +
                      (offline ? "selected" : "")
                    }
                  >
                    <WifiOff size={16} />
                    Offline
                  </button>

                </div>

              </div>

              {/* DRAG AND DROP */}

              <div
                onDragOver={e => {
                  e.preventDefault();
                  setDrag(true);
                }}
                onDragLeave={() => setDrag(false)}
                onDrop={e => {
                  e.preventDefault();
                  setDrag(false);
                  select(e.dataTransfer.files[0]);
                }}
                className={
                  "border-2 border-dashed rounded-xl p-10 text-center " +
                  (drag
                    ? "border-cyan-400 bg-cyan-950/30"
                    : "border-slate-700 bg-slate-950/30")
                }
              >

                <UploadCloud
                  size={48}
                  className="mx-auto text-cyan-400 mb-4"
                />

                <h3 className="text-lg font-medium">
                  Drag and drop your file
                </h3>

                <p className="text-sm text-slate-500 mt-2">
                  Windows PE files for local ML analysis.
                  Maximum 32 MB.
                </p>

                <input
                  ref={input}
                  type="file"
                  className="hidden"
                  onChange={e => {
                    select(e.target.files[0]);
                    e.target.value = "";
                  }}
                />

                <button
                  disabled={busy}
                  onClick={() => input.current.click()}
                  className="primary-button mt-5"
                >
                  Browse files
                </button>

              </div>

              {/* SELECTED FILE */}

              {file && (

                <div className="flex items-center gap-3 bg-slate-950/50 rounded-lg p-4 mt-4">

                  <FileText className="text-cyan-400" />

                  <div className="flex-1 min-w-0">

                    <p className="truncate">
                      {file.name}
                    </p>

                    <p className="text-xs text-slate-500">
                      {(file.size / 1024).toFixed(2)} KB
                    </p>

                  </div>

                  <button
                    disabled={busy || !online}
                    onClick={scan}
                    className="primary-button flex items-center gap-2"
                  >

                    {busy ? (
                      <LoaderCircle
                        size={18}
                        className="animate-spin"
                      />
                    ) : (
                      <ScanLine size={18} />
                    )}

                    {busy ? "Scanning..." : "Scan file"}

                  </button>

                </div>

              )}

              <p className="text-xs text-slate-500 mt-4">

                {offline
                  ? "Offline mode: no external intelligence requests."
                  : "Hybrid mode: only the SHA-256 hash is sent to VirusTotal."}

              </p>

              {error && (
                <p role="alert" className="mt-4 text-red-400">
                  {error}
                </p>
              )}

            </section>

            {/* ANALYSIS RESULTS */}

            <section id="analytics" className="space-y-6">

              {result && (

                <>

                  {/* THREAT ASSESSMENT */}

                  <div className="panel">

                    <p className="text-sm text-slate-400">
                      Threat assessment · {result.scan_mode}
                    </p>

                    <h3
                      className="text-3xl font-bold mt-2"
                      style={{ color }}
                    >
                      {risk} Risk
                    </h3>

                    <p className="mt-3 text-slate-400">
                      {result.assessment.reason}
                    </p>

                    <p className="mt-4">
                      {result.filename}
                    </p>

                    <p className="text-xs text-slate-500 break-all font-mono mt-2">
                      SHA-256: {result.sha256}
                    </p>

                    {result.scan_id && (
  <div className="flex items-center gap-4 mt-4">
    <p className="text-xs text-cyan-400">
      Scan ID: #{result.scan_id}
    </p>

    <a
      href={`/api/reports/${result.scan_id}`}
      download
      className="primary-button flex items-center gap-2"
    >
      <FileText size={18} />
      Download PDF
    </a>
  </div>
)}

                  </div>

                  <div className="grid lg:grid-cols-2 gap-4">

                    {/* LOCAL ML ANALYSIS */}

                    <div className="panel">

                      <h3 className="font-semibold mb-5">
                        Local ML Analysis
                      </h3>

                      {ml && ml.status === "completed" ? (

                        <>

                          <div className="text-5xl font-bold text-cyan-400">
                            {ml.malware_probability}%
                          </div>

                          <p className="text-sm text-slate-400 mt-2">
                            Estimated malware probability
                          </p>

                          <div className="relative h-3 bg-slate-800 rounded-full mt-6">

                            <div
                              className="h-full rounded-full bg-cyan-400"
                              style={{
                                width: `${ml.malware_probability}%`
                              }}
                            />

                            <div
                              className="absolute top-0 h-full w-0.5 bg-amber-400"
                              style={{
                                left: `${ml.threshold * 100}%`
                              }}
                            />

                          </div>

                          <p className="mt-4">
                            Classification:{" "}
                            <strong>{ml.prediction}</strong>
                          </p>

                          <p className="text-xs text-slate-500 mt-2">
                            Threshold: {ml.threshold * 100}%
                            {" · "}
                            Features: {ml.feature_count}
                          </p>

                        </>

                      ) : (

                        <p className="text-slate-400">
                          {ml
                            ? ml.message || "Analysis unavailable"
                            : "Analysis unavailable"}
                        </p>

                      )}

                    </div>

                    {/* VIRUSTOTAL */}

                    <div className="panel">

                      <h3 className="font-semibold mb-5">
                        VirusTotal Intelligence
                      </h3>

                      {vt && vt.status === "found" ? (

                        <>

                          <div
                            className="text-5xl font-bold"
                            style={{ color }}
                          >
                            {total
                              ? `${vt.malicious}/${total}`
                              : "N/A"}
                          </div>

                          <p className="text-sm text-slate-400 mt-2">
                            Malicious detections
                          </p>

                          <div className="grid grid-cols-2 gap-3 mt-5">

                            <p className="text-red-400">
                              Malicious: {vt.malicious}
                            </p>

                            <p className="text-amber-400">
                              Suspicious: {vt.suspicious}
                            </p>

                            <p className="text-green-400">
                              Harmless: {vt.harmless}
                            </p>

                            <p className="text-slate-400">
                              Undetected: {vt.undetected}
                            </p>

                          </div>

                          <p className="text-xs text-slate-500 mt-3">
                            Unsupported and failed engines excluded.
                          </p>

                        </>

                      ) : (

                        <p className="text-slate-400">
                          {vt
                            ? vt.message || "Intelligence unavailable"
                            : "Intelligence unavailable"}
                        </p>

                      )}

                    </div>

                  </div>

                  {/* SHAP CHART */}

                  {chart.length > 0 && (

                    <div className="panel">

                      <h3 className="text-lg font-semibold">
                        Explainable AI — SHAP
                      </h3>

                      <p className="text-sm text-slate-500 mb-6">
                        Features influencing the prediction
                      </p>

                      <ResponsiveContainer width="100%" height={380}>

                        <BarChart
                          data={chart}
                          layout="vertical"
                          margin={{ left: 10, right: 20 }}
                        >

                          <XAxis
                            type="number"
                            stroke="#64748b"
                          />

                          <YAxis
                            type="category"
                            dataKey="name"
                            width={145}
                            stroke="#94a3b8"
                            tick={{ fontSize: 11 }}
                          />

                          <Tooltip
                            contentStyle={{
                              background: "#111b2b",
                              border: "1px solid #334155",
                              borderRadius: "8px"
                            }}
                          />

                          <ReferenceLine
                            x={0}
                            stroke="#64748b"
                          />

                          <Bar
                            dataKey="contribution"
                            radius={3}
                          >

                            {chart.map(x => (

                              <Cell
                                key={x.feature}
                                fill={
                                  x.contribution > 0
                                    ? "#f87171"
                                    : x.contribution < 0
                                      ? "#4ade80"
                                      : "#94a3b8"
                                }
                              />

                            ))}

                          </Bar>

                        </BarChart>

                      </ResponsiveContainer>

                      <div className="flex gap-5 text-xs mt-3">

                        <span className="text-green-400">
                          Benign contribution
                        </span>

                        <span className="text-red-400">
                          Malicious contribution
                        </span>

                      </div>

                      <p className="text-xs text-slate-500 mt-3">
                        Contributions represent raw model scores,
                        not probability percentage changes.
                      </p>

                    </div>

                  )}

                  {/* STATIC FEATURES */}

                  {ml && ml.features && (

                    <div className="panel">

                      <h3 className="text-lg font-semibold mb-5">
                        Static File Characteristics
                      </h3>

                      <div className="grid sm:grid-cols-2 xl:grid-cols-3 gap-3">

                        {Object.entries(ml.features).map(([k, v]) => (

                          <div
                            key={k}
                            className="bg-slate-950/50 p-3 rounded-lg"
                          >

                            <p className="text-xs text-slate-500 capitalize">
                              {k.replaceAll("_", " ")}
                            </p>

                            <p className="font-mono mt-1">
                              {Number.isInteger(v)
                                ? v.toLocaleString()
                                : Number(v).toFixed(4)}
                            </p>

                          </div>

                        ))}

                      </div>

                    </div>

                  )}

                  {/* ANTIVIRUS ENGINE RESULTS */}

                  {vt && vt.engine_results && (

                    <div className="panel">

                      <div className="flex justify-between items-center flex-wrap gap-3 mb-5">

                        <h3 className="text-lg font-semibold">
                          Antivirus Engine Results
                        </h3>

                        <div className="flex gap-2 items-center bg-slate-950 rounded-lg px-3 py-2">

                          <Search size={16} />

                          <input
                            aria-label="Search engines"
                            value={search}
                            onChange={e => setSearch(e.target.value)}
                            placeholder="Search engines..."
                            className="bg-transparent outline-none text-sm w-40"
                          />

                        </div>

                      </div>

                      <div className="overflow-auto max-h-96">

                        <table className="w-full text-sm text-left">

                          <thead className="sticky top-0 bg-[#111b2b]">

                            <tr>
                              <th className="p-3">Engine</th>
                              <th className="p-3">Category</th>
                              <th className="p-3">Result</th>
                            </tr>

                          </thead>

                          <tbody>

                            {engines.map(x => (

                              <tr
                                key={x.engine_name}
                                className="border-b border-slate-800"
                              >

                                <td className="p-3">
                                  {x.engine_name}
                                </td>

                                <td
                                  className={
                                    "p-3 " +
                                    (x.category === "malicious"
                                      ? "text-red-400"
                                      : x.category === "suspicious"
                                        ? "text-amber-400"
                                        : "text-slate-400")
                                  }
                                >
                                  {x.category}
                                </td>

                                <td className="p-3">
                                  {x.result || "—"}
                                </td>

                              </tr>

                            ))}

                          </tbody>

                        </table>

                      </div>

                    </div>

                  )}

                  <p className="text-xs text-slate-500 text-center">
                    SentinelX is a research prototype.
                    Low risk does not guarantee file safety.
                  </p>

                </>

              )}

            </section>

          </>

        )}

      </main>

    </div>
  );
}