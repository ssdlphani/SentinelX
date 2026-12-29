import { useEffect, useRef, useState } from "react";
import {
  ShieldCheck, LayoutDashboard, ScanLine,
  ChartNoAxesCombined, History, FileText,
  Settings, UploadCloud, Globe, WifiOff,
  FileCode, LoaderCircle, AlertTriangle,
  CheckCircle2, Cpu, Search
} from "lucide-react";

import {
  BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, Cell, ReferenceLine
} from "recharts";

import { checkHealth, scanFile } from "./services/api";

const metrics = [
  { label: "Accuracy", value: "90.48%" },
  { label: "Precision", value: "91.63%" },
  { label: "Recall", value: "89.10%" },
  { label: "F1 Score", value: "90.35%" }
];

const riskColors = {
  Low: "#4ade80",
  Medium: "#facc15",
  High: "#fb923c",
  Critical: "#f87171",
  Unknown: "#94a3b8"
};

function App() {
  const [online, setOnline] = useState(false);
  const [file, setFile] = useState(null);
  const [offline, setOffline] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [dragging, setDragging] = useState(false);

  const fileInput = useRef(null);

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

  function selectFile(selected) {
    if (!selected || scanning) return;

    setError("");

    if (selected.size > 32 * 1024 * 1024) {
      setError("File exceeds the 32 MB limit.");
      return;
    }

    if (selected.size === 0) {
      setError("The selected file is empty.");
      return;
    }

    setFile(selected);
    setResult(null);
  }

  async function handleScan() {
    if (!file || scanning) return;

    setScanning(true);
    setError("");
    setResult(null);

    try {
      const response = await scanFile(file, offline);
      setResult(response);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(
        typeof detail === "string"
          ? detail
          : "Scan failed. Check the backend connection."
      );
    } finally {
      setScanning(false);
    }
  }

  const ml = result?.ml_analysis;
  const vt = result?.virustotal_analysis;
  const risk = result?.assessment?.risk_level;
  const riskColor = riskColors[risk] || "#94a3b8";

  const engines = Object.values(
    vt?.engine_results || {}
  ).filter(engine =>
    `${engine.engine_name} ${engine.category} ${engine.result || ""}`
      .toLowerCase()
      .includes(search.toLowerCase())
  );

  const assessedEngines =
    (vt?.malicious || 0) +
    (vt?.suspicious || 0) +
    (vt?.harmless || 0) +
    (vt?.undetected || 0);

  const chartData = (ml?.indicators || []).map(item => ({
    ...item,
    name: item.feature.replaceAll("_", " ")
  }));

  return (
    <div className="min-h-screen bg-[#090e17] text-slate-200">

      {/* Sidebar */}

      <aside className="hidden md:flex fixed left-0 top-0
        h-screen w-60 flex-col border-r border-slate-800
        bg-[#0c1320] p-5">

        <div className="flex items-center gap-3 mb-12">
          <ShieldCheck size={36} className="text-cyan-400" />
          <div>
            <h1 className="text-xl font-bold">SentinelX</h1>
            <p className="text-xs text-slate-500">
              Threat Intelligence
            </p>
          </div>
        </div>

        <p className="text-xs text-slate-500 mb-4">
          WORKSPACE
        </p>

        <nav className="space-y-2">
          <a href="#overview" className="nav-item">
            <LayoutDashboard size={19} /> Overview
          </a>

          <a href="#scanner" className="nav-item active">
            <ScanLine size={19} /> File Scanner
          </a>

          <a href="#analytics" className="nav-item">
            <ChartNoAxesCombined size={19} /> Analytics
          </a>

          <div className="nav-item opacity-40">
            <History size={19} /> History
            <span className="ml-auto text-xs">Soon</span>
          </div>

          <div className="nav-item opacity-40">
            <FileText size={19} /> Reports
            <span className="ml-auto text-xs">Soon</span>
          </div>
        </nav>

        <div className="mt-auto panel text-sm">
          <div className="flex items-center gap-2">
            <Cpu size={18} className="text-cyan-400" />
            <span>LightGBM V2</span>
          </div>

          <p className="text-xs text-slate-500 mt-2">
            23 static features
          </p>

          <p className="text-xs text-slate-500">
            SHAP explainability enabled
          </p>
        </div>
      </aside>

      {/* Main workspace */}

      <main className="md:ml-60 p-5 lg:p-8">

        <header className="flex justify-between
          items-center mb-8 gap-4">

          <div>
            <h2 className="text-2xl font-bold">
              Threat Analysis
            </h2>
            <p className="text-sm text-slate-500 mt-1">
              Explainable AI malware detection
            </p>
          </div>

          <div className={`flex items-center gap-2 text-sm
            ${online ? "text-green-400" : "text-red-400"}`}>
            <span className="h-2 w-2 rounded-full
              bg-current" />
            {online ? "System online" : "Backend offline"}
          </div>
        </header>

        {/* Model performance */}

        <section id="overview"
          className="grid grid-cols-2 xl:grid-cols-4
          gap-4 mb-8">

          {metrics.map(metric => (
            <div className="panel" key={metric.label}>
              <p className="text-sm text-slate-400">
                {metric.label}
              </p>

              <h3 className="text-3xl font-bold mt-2">
                {metric.value}
              </h3>

              <p className="text-xs text-cyan-500 mt-2">
                EMBER held-out test
              </p>
            </div>
          ))}
        </section>

        {/* Scanner */}

        <section id="scanner" className="panel mb-8">

          <div className="flex justify-between
            items-center mb-6 flex-wrap gap-3">

            <h3 className="text-lg font-semibold">
              File Scanner
            </h3>

            <div className="flex bg-slate-950
              rounded-lg p-1">

              <button
                disabled={scanning}
                onClick={() => setOffline(false)}
                className={`mode-button
                  ${!offline ? "selected" : ""}`}>
                <Globe size={16} /> Hybrid
              </button>

              <button
                disabled={scanning}
                onClick={() => setOffline(true)}
                className={`mode-button
                  ${offline ? "selected" : ""}`}>
                <WifiOff size={16} /> Offline
              </button>

            </div>
          </div>

          <div
            onDragOver={event => {
              event.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={event => {
              event.preventDefault();
              setDragging(false);
              selectFile(event.dataTransfer.files[0]);
            }}
            className={`border-2 border-dashed
              rounded-xl p-10 text-center transition
              ${dragging
                ? "border-cyan-400 bg-cyan-950/30"
                : "border-slate-700 bg-slate-950/30"}`}
          >

            <UploadCloud size={48}
              className="mx-auto text-cyan-400 mb-4" />

            <h3 className="text-lg font-medium">
              Drag and drop your file
            </h3>

            <p className="text-sm text-slate-500 mt-2">
              Windows PE files for local ML analysis.
              Maximum 32 MB.
            </p>

            <input
              ref={fileInput}
              type="file"
              className="hidden"
              onChange={event => {
                selectFile(event.target.files[0]);
                event.target.value = "";
              }}
            />

            <button
              disabled={scanning}
              onClick={() => fileInput.current.click()}
              className="primary-button mt-5">
              Browse files
            </button>

          </div>

          {file && (
            <div className="flex items-center gap-3
              bg-slate-950/50 rounded-lg p-4 mt-4">

              <FileCode className="text-cyan-400" />

              <div className="flex-1 min-w-0">
                <p className="font-medium truncate">
                  {file.name}
                </p>
                <p className="text-xs text-slate-500">
                  {(file.size / 1024).toFixed(2)} KB
                </p>
              </div>

              <button
                disabled={scanning || !online}
                onClick={handleScan}
                className="primary-button flex
                  items-center gap-2">

                {scanning ? (
                  <>
                    <LoaderCircle size={18}
                      className="animate-spin" />
                    Scanning...
                  </>
                ) : (
                  <>
                    <ScanLine size={18} /> Scan file
                  </>
                )}

              </button>
            </div>
          )}

          <p className="text-xs text-slate-500 mt-4">
            {offline
              ? "Offline mode: no external threat intelligence requests."
              : "Hybrid mode: only the SHA-256 hash is sent to VirusTotal."}
          </p>

          {error && (
            <div className="mt-4 p-3 rounded-lg
              bg-red-950/30 text-red-400 flex gap-2">
              <AlertTriangle size={20} />
              {error}
            </div>
          )}
        </section>

        {/* Scan results */}

        {result && (
          <section id="analytics" className="space-y-6">

            <div className="panel">

              <div className="flex justify-between
                items-center gap-3">

                <div>
                  <p className="text-sm text-slate-400">
                    Threat assessment
                  </p>
                  <h3 className="text-3xl font-bold mt-1"
                    style={{ color: riskColor }}>
                    {risk} Risk
                  </h3>
                </div>

                <ShieldCheck size={44}
                  style={{ color: riskColor }} />
              </div>

              <p className="mt-3 text-slate-400">
                {result.assessment.reason}
              </p>

              <p className="text-sm mt-4">
                {result.filename}
              </p>

              <p className="text-xs text-slate-500
                break-all mt-2 font-mono">
                SHA-256: {result.sha256}
              </p>

            </div>

            <div className="grid lg:grid-cols-2 gap-4">

              {/* ML result */}

              <div className="panel">

                <h3 className="font-semibold mb-5">
                  Local ML Analysis
                </h3>

                {ml?.status === "completed" ? (
                  <>
                    <div className="text-5xl font-bold
                      text-cyan-400">
                      {ml.malware_probability}%
                    </div>

                    <p className="text-sm text-slate-400 mt-2">
                      Estimated malware probability
                    </p>

                    <div className="relative h-3 bg-slate-800
                      rounded-full mt-6">

                      <div className="h-full rounded-full
                        bg-cyan-400"
                        style={{
                          width: `${ml.malware_probability}%`
                        }} />

                      <div className="absolute top-0
                        h-full w-0.5 bg-amber-400"
                        style={{
                          left: `${ml.threshold * 100}%`
                        }} />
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
                    {ml?.message || "Analysis unavailable"}
                  </p>
                )}
              </div>

              {/* VirusTotal result */}

              <div className="panel">

                <h3 className="font-semibold mb-5">
                  VirusTotal Intelligence
                </h3>

                {vt?.status === "found" ? (
                  <>
                    <div className="text-5xl font-bold"
                      style={{ color: riskColor }}>
                      {vt.malicious}/{assessedEngines}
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
                      Unsupported and failed engines excluded
                      from the detection denominator.
                    </p>
                  </>
                ) : (
                  <p className="text-slate-400">
                    {vt?.message || "Intelligence unavailable"}
                  </p>
                )}
              </div>
            </div>

            {/* SHAP chart */}

            {chartData.length > 0 && (
              <div className="panel">

                <h3 className="text-lg font-semibold">
                  Explainable AI — SHAP
                </h3>

                <p className="text-sm text-slate-500 mt-1 mb-6">
                  Features influencing the model prediction
                </p>

                <ResponsiveContainer width="100%" height={380}>
                  <BarChart data={chartData}
                    layout="vertical"
                    margin={{ left: 10, right: 20 }}>

                    <XAxis type="number" stroke="#64748b" />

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

                    <ReferenceLine x={0} stroke="#64748b" />

                    <Bar dataKey="contribution"
                      radius={[3, 3, 3, 3]}>

                      {chartData.map((item, index) => (
                        <Cell key={index}
                          fill={item.contribution > 0
                            ? "#f87171"
                            : "#4ade80"} />
                      ))}

                    </Bar>
                  </BarChart>
                </ResponsiveContainer>

                <div className="flex gap-5 text-xs mt-3">
                  <span className="text-green-400">
                    ● Benign contribution
                  </span>
                  <span className="text-red-400">
                    ● Malicious contribution
                  </span>
                </div>

                <p className="text-xs text-slate-500 mt-3">
                  Contributions represent raw model scores,
                  not probability percentage changes.
                </p>

              </div>
            )}

            {/* Extracted features */}

            {ml?.features && (
              <div className="panel">
                <h3 className="text-lg font-semibold mb-5">
                  Static File Characteristics
                </h3>

                <div className="grid sm:grid-cols-2
                  xl:grid-cols-3 gap-3">

                  {Object.entries(ml.features).map(
                    ([key, value]) => (
                      <div key={key}
                        className="bg-slate-950/50
                        p-3 rounded-lg">

                        <p className="text-xs text-slate-500
                          capitalize">
                          {key.replaceAll("_", " ")}
                        </p>

                        <p className="font-mono mt-1">
                          {Number.isInteger(value)
                            ? value.toLocaleString()
                            : Number(value).toFixed(4)}
                        </p>
                      </div>
                    )
                  )}
                </div>
              </div>
            )}

            {/* Antivirus results */}

            {vt?.engine_results && (
              <div className="panel">

                <div className="flex justify-between
                  items-center flex-wrap gap-3 mb-5">

                  <h3 className="text-lg font-semibold">
                    Antivirus Engine Results
                  </h3>

                  <div className="flex items-center gap-2
                    bg-slate-950 border border-slate-800
                    rounded-lg px-3 py-2">

                    <Search size={16}
                      className="text-slate-500" />

                    <input
                      value={search}
                      onChange={event =>
                        setSearch(event.target.value)}
                      placeholder="Search engines..."
                      className="bg-transparent outline-none
                        text-sm w-40"
                    />

                  </div>
                </div>

                <div className="overflow-auto max-h-96">

                  <table className="w-full text-sm text-left">

                    <thead className="sticky top-0
                      bg-[#111b2b] text-slate-400">
                      <tr>
                        <th className="p-3">Engine</th>
                        <th className="p-3">Category</th>
                        <th className="p-3">Result</th>
                      </tr>
                    </thead>

                    <tbody>
                      {engines.map(engine => (
                        <tr key={engine.engine_name}
                          className="border-b border-slate-800">

                          <td className="p-3">
                            {engine.engine_name}
                          </td>

                          <td className={`p-3 ${
                            engine.category === "malicious"
                              ? "text-red-400"
                              : engine.category === "suspicious"
                              ? "text-amber-400"
                              : "text-slate-400"
                          }`}>
                            {engine.category}
                          </td>

                          <td className="p-3">
                            {engine.result || "—"}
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
              Low-risk results do not guarantee file safety.
            </p>

          </section>
        )}

      </main>
    </div>
  );
}

export default App;