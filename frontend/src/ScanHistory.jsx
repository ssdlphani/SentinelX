import { useEffect, useState } from "react";
import axios from "axios";

import {
    History,
    Search,
    RefreshCw,
    Eye,
    Trash2,
    FileCode,
    ChevronLeft,
    ChevronRight,
    LoaderCircle,
    AlertTriangle
} from "lucide-react";

const PAGE_SIZE = 25;

const riskColors = {
    Low: "#4ade80",
    Medium: "#facc15",
    High: "#fb923c",
    Critical: "#f87171",
    Unknown: "#94a3b8"
};

export default function ScanHistory({ onView }) {
    const [records, setRecords] = useState([]);
    const [search, setSearch] = useState("");
    const [risk, setRisk] = useState("");
    const [page, setPage] = useState(0);
    const [hasNext, setHasNext] = useState(false);
    const [loading, setLoading] = useState(true);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const [refresh, setRefresh] = useState(0);

    useEffect(() => {
        const controller = new AbortController();

        async function loadHistory() {
            setLoading(true);
            setError("");

            try {
                const response = await axios.get("/api/history", {
                    params: {
                        search: search,
                        risk: risk,
                        limit: PAGE_SIZE + 1,
                        offset: page * PAGE_SIZE
                    },
                    signal: controller.signal
                });

                setHasNext(response.data.length > PAGE_SIZE);
                setRecords(response.data.slice(0, PAGE_SIZE));

            } catch (e) {
                if (!controller.signal.aborted) {
                    setError("Unable to retrieve scan history.");
                }
            } finally {
                if (!controller.signal.aborted) {
                    setLoading(false);
                }
            }
        }

        const timer = setTimeout(loadHistory, 250);

        return () => {
            clearTimeout(timer);
            controller.abort();
        };

    }, [search, risk, page, refresh]);

    async function viewScan(id) {
        setBusy(true);
        setError("");

        try {
            const response = await axios.get(
                `/api/history/${id}`
            );

            onView(response.data);

        } catch {
            setError("Unable to retrieve scan details.");
        } finally {
            setBusy(false);
        }
    }

    async function removeScan(id) {
        const confirmed = window.confirm(
            "Permanently delete this scan record?"
        );

        if (!confirmed) return;

        setBusy(true);
        setError("");

        try {
            await axios.delete(`/api/history/${id}`);

            if (records.length === 1 && page > 0) {
                setPage(page - 1);
            } else {
                setRefresh(n => n + 1);
            }

        } catch {
            setError("Unable to delete scan record.");
        } finally {
            setBusy(false);
        }
    }

    function formatSize(bytes) {
        if (bytes >= 1024 * 1024) {
            return (bytes / (1024 * 1024)).toFixed(2) + " MB";
        }

        return (bytes / 1024).toFixed(2) + " KB";
    }

    function formatDate(value) {
        if (!value) return "â€”";

        const date = new Date(
            value.replace(" ", "T") + "Z"
        );

        if (Number.isNaN(date.getTime())) {
            return value;
        }

        return date.toLocaleString("en-IN", {
            timeZone: "UTC",
            dateStyle: "medium",
            timeStyle: "short"
        }) + " UTC";
    }

    return ( <
        div className = "space-y-6" >

        { /* HEADER */ }

        <
        div className = "panel" >

        <
        div className = "flex justify-between items-center gap-4 flex-wrap" >

        <
        div className = "flex items-center gap-3" >

        <
        History size = { 30 }
        className = "text-cyan-400" /
        >

        <
        div >
        <
        h3 className = "text-xl font-semibold" >
        Scan History <
        /h3>

        <
        p className = "text-sm text-slate-500" >
        Retrieve and manage previous scans <
        /p> <
        /div>

        <
        /div>

        <
        button disabled = { loading || busy }
        onClick = {
            () => setRefresh(n => n + 1) }
        className = "primary-button flex items-center gap-2" >
        <
        RefreshCw size = { 16 }
        />
        Refresh <
        /button>

        <
        /div>

        <
        /div>

        { /* SEARCH AND FILTERS */ }

        <
        div className = "panel" >

        <
        div className = "flex gap-4 flex-wrap" >

        <
        div className = "flex flex-1 items-center gap-3 bg-slate-950 border border-slate-800 rounded-lg px-4 py-3" >

        <
        Search size = { 18 }
        className = "text-slate-500" /
        >

        <
        input type = "text"
        aria-label = "Search scan history"
        value = { search }
        disabled = { busy }
        onChange = {
            e => {
                setSearch(e.target.value);
                setPage(0);
            }
        }
        placeholder = "Search filename or SHA-256..."
        className = "bg-transparent outline-none w-full text-sm" /
        >

        <
        /div>

        <
        select aria-label = "Filter by risk"
        value = { risk }
        disabled = { busy }
        onChange = {
            e => {
                setRisk(e.target.value);
                setPage(0);
            }
        }
        className = "bg-slate-950 border border-slate-800 rounded-lg px-4 py-3 text-sm" >
        <
        option value = "" > All risks < /option> <
        option value = "Low" > Low risk < /option> <
        option value = "Medium" > Medium risk < /option> <
        option value = "High" > High risk < /option> <
        option value = "Critical" > Critical risk < /option> <
        option value = "Unknown" > Unknown risk < /option> <
        /select>

        <
        button disabled = { busy }
        onClick = {
            () => {
                setSearch("");
                setRisk("");
                setPage(0);
            }
        }
        className = "mode-button" >
        Clear filters <
        /button>

        <
        /div>

        <
        /div>

        { /* ERROR MESSAGE */ }

        {
            error && (

                <
                div role = "alert"
                className = "panel flex items-center gap-3 text-red-400" >

                <
                AlertTriangle size = { 20 }
                />

                { error }

                <
                /div>

            )
        }

        { /* HISTORY TABLE */ }

        <
        div className = "panel" >

        {
            loading ? (

                <
                div className = "flex flex-col items-center justify-center py-16 gap-3" >

                <
                LoaderCircle size = { 36 }
                className = "animate-spin text-cyan-400" /
                >

                <
                p className = "text-slate-400" >
                Loading scan history... <
                /p>

                <
                /div>

            ) : records.length === 0 ? (

                <
                div className = "text-center py-16" >

                <
                History size = { 48 }
                className = "mx-auto text-slate-600 mb-4" /
                >

                <
                h3 className = "text-lg font-medium" >
                No scan records found <
                /h3>

                <
                p className = "text-sm text-slate-500 mt-2" > {
                    search || risk ?
                    "Try changing your search filters." :
                        "Scan a file to create your first history record."
                } <
                /p>

                <
                /div>

            ) : (

                <
                div className = "overflow-x-auto" >

                <
                table className = "w-full text-sm text-left" >

                <
                thead className = "text-slate-400 border-b border-slate-800" >

                <
                tr >
                <
                th className = "p-3" > ID < /th> <
                th className = "p-3" > Filename < /th> <
                th className = "p-3" > Risk < /th> <
                th className = "p-3" > Prediction < /th> <
                th className = "p-3" > ML Score < /th> <
                th className = "p-3" > VirusTotal < /th> <
                th className = "p-3" > Mode < /th> <
                th className = "p-3" > Date < /th> <
                th className = "p-3" > Actions < /th> <
                /tr>

                <
                /thead>

                <
                tbody >

                {
                    records.map(record => (

                        <
                        tr key = { record.id }
                        className = "border-b border-slate-800" >

                        <
                        td className = "p-3 text-slate-500" > #{ record.id } <
                        /td>

                        <
                        td className = "p-3" >

                        <
                        div className = "flex items-center gap-2" >

                        <
                        FileCode size = { 18 }
                        className = "text-cyan-400 shrink-0" /
                        >

                        <
                        div className = "min-w-0" >

                        <
                        p className = "font-medium truncate max-w-40"
                        title = { record.filename } >
                        { record.filename } <
                        /p>

                        <
                        p className = "text-xs text-slate-500" > { formatSize(record.file_size) } <
                        /p>

                        <
                        /div>

                        <
                        /div>

                        <
                        /td>

                        <
                        td className = "p-3" >

                        <
                        span className = "font-medium"
                        style = {
                            {
                                color: riskColors[record.risk_level] ||
                                    riskColors.Unknown
                            }
                        } >
                        { record.risk_level } <
                        /span>

                        <
                        /td>

                        <
                        td className = "p-3" >

                        { record.prediction || "N/A" }

                        <
                        /td>

                        <
                        td className = "p-3 font-mono" >

                        {
                            record.malware_probability != null ?
                            Number(record.malware_probability).toFixed(2) + "%" :
                                "N/A"
                        }

                        <
                        /td>

                        <
                        td className = "p-3 font-mono" >

                        {
                            record.vt_total > 0 ?
                            `${record.vt_malicious}/${record.vt_total}` :
                                "N/A"
                        }

                        <
                        /td>

                        <
                        td className = "p-3 capitalize" >

                        { record.scan_mode }

                        <
                        /td>

                        <
                        td className = "p-3 text-xs text-slate-400 whitespace-nowrap" >

                        { formatDate(record.scanned_at) }

                        <
                        /td>

                        <
                        td className = "p-3" >

                        <
                        div className = "flex items-center gap-3" >

                        <
                        button disabled = { busy }
                        onClick = {
                            () => viewScan(record.id) }
                        className = "text-cyan-400"
                        title = "View scan details"
                        aria-label = "View scan details" >
                        <
                        Eye size = { 19 }
                        /> <
                        /button>

                        <
                        button disabled = { busy }
                        onClick = {
                            () => removeScan(record.id) }
                        className = "text-red-400"
                        title = "Delete scan"
                        aria-label = "Delete scan" >
                        <
                        Trash2 size = { 18 }
                        /> <
                        /button>

                        <
                        /div>

                        <
                        /td>

                        <
                        /tr>

                    ))
                }

                <
                /tbody>

                <
                /table>

                <
                /div>

            )
        }

        { /* PAGINATION */ }

        <
        div className = "flex justify-between items-center gap-3 mt-5 flex-wrap" >

        <
        p className = "text-sm text-slate-500" >

        {
            records.length > 0 ?
            `Showing ${page * PAGE_SIZE + 1}â€“${page * PAGE_SIZE + records.length}` :
                "0 records"
        }

        <
        /p>

        <
        div className = "flex items-center gap-4" >

        <
        button disabled = { page === 0 || loading || busy }
        onClick = {
            () => setPage(p => p - 1) }
        className = "mode-button" >
        <
        ChevronLeft size = { 18 }
        />
        Previous <
        /button>

        <
        span className = "text-sm text-slate-400" >
        Page { page + 1 } <
        /span>

        <
        button disabled = {!hasNext || loading || busy }
        onClick = {
            () => setPage(p => p + 1) }
        className = "mode-button" >
        Next <
        ChevronRight size = { 18 }
        /> <
        /button>

        <
        /div>

        <
        /div>

        <
        /div>

        <
        p className = "text-xs text-slate-500 text-center" >
        Scan history is stored in the local SentinelX database.Original uploaded binaries are not retained. <
        /p>

        <
        /div>
    );
}
