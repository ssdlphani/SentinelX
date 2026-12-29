
import os
import json
import asyncio
from pathlib import Path

import streamlit as st
import pandas as pd


# ==========================================
# CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SentinelX",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

BASE_DIR = Path(__file__).resolve().parent

MAX_FILE_SIZE = 32 * 1024 * 1024

PUBLIC_DEMO = (
    os.getenv("SENTINELX_PUBLIC_DEMO", "true").lower()
    != "false"
)


# ==========================================
# CUSTOM CSS
# ==========================================

st.markdown("""
<style>

.block-container {
    max-width: 1400px;
    padding-top: 2rem;
    padding-bottom: 2rem;
}

[data-testid="stAppViewContainer"] {
    background: #080D17;
}

[data-testid="stHeader"] {
    background: transparent;
}

[data-testid="stSidebar"] {
    background: #111827;
    border-right: 1px solid #263244;
}

[data-testid="stMetric"] {
    background: #111827;
    border: 1px solid #263244;
    border-radius: 12px;
    padding: 20px;
    transition: border-color 0.2s;
}

[data-testid="stMetric"]:hover {
    border-color: #22C55E;
}

[data-testid="stMetricValue"] {
    color: #22C55E;
    font-weight: 700;
}

[data-testid="stFileUploaderDropzone"] {
    background: #111827;
    border: 2px dashed #334155;
    border-radius: 14px;
    padding: 24px;
}

.stButton > button {
    border-radius: 8px;
    font-weight: 600;
    min-height: 44px;
}

[data-testid="stExpander"] {
    border: 1px solid #263244;
    border-radius: 10px;
}

[data-testid="stDataFrame"] {
    border-radius: 10px;
    overflow: hidden;
}

h1, h2, h3 {
    letter-spacing: -0.5px;
}

.brand-title {
    font-size: 38px;
    font-weight: 800;
    letter-spacing: 3px;
    color: #E2E8F0;
    margin-bottom: 0px;
}

.brand-accent {
    color: #22C55E;
}

.brand-subtitle {
    color: #94A3B8;
    font-size: 15px;
    margin-bottom: 24px;
}

.feature-card {
    background: #111827;
    border: 1px solid #263244;
    border-radius: 12px;
    padding: 22px;
    min-height: 165px;
}

.feature-card h3 {
    color: #22C55E;
    font-size: 19px;
}

.feature-card p {
    color: #94A3B8;
    font-size: 14px;
    line-height: 1.6;
}

.section-label {
    color: #94A3B8;
    font-size: 12px;
    letter-spacing: 2px;
    font-weight: 600;
    margin-bottom: 12px;
}

.footer {
    color: #64748B;
    text-align: center;
    font-size: 12px;
    padding: 20px;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# CACHED RESOURCES
# ==========================================

@st.cache_resource
@st.cache_resource
def load_engine():
    from backend.safe_scanner import safe_scan
    return safe_scan


@st.cache_resource
def load_demo_engine():
    from ml.explain_model import explain_prediction
    return explain_prediction


@st.cache_data
def load_demo_samples():

    path = BASE_DIR / "demo" / "samples.json"

    if not path.exists():
        return []

    return json.loads(
        path.read_text(encoding="utf-8")
    )


# ==========================================
# SESSION STATE
# ==========================================

if "scan_result" not in st.session_state:
    st.session_state.scan_result = None

if "demo_result" not in st.session_state:
    st.session_state.demo_result = None


# ==========================================
# REUSABLE UI FUNCTIONS
# ==========================================

def show_brand():

    st.markdown("""
        <div class="brand-title">
            SENTINEL<span class="brand-accent">X</span>
        </div>
        <div class="brand-subtitle">
            Explainable AI Threat Intelligence
        </div>
    """, unsafe_allow_html=True)


def show_metrics():

    a, b, c, d = st.columns(4)

    a.metric("Accuracy", "90.48%")
    b.metric("Precision", "91.63%")
    c.metric("Recall", "89.10%")
    d.metric("F1 Score", "90.35%")


def show_shap(result):

    st.divider()
    st.subheader("Explainable AI — SHAP")

    st.caption(
        "Significant features influencing the model prediction."
    )

    indicators = pd.DataFrame(
        result.get("indicators", [])
    )

    if indicators.empty:

        st.info("No detection indicators available.")
        return

    chart_data = indicators[
        ["feature", "contribution"]
    ].copy()

    chart_data["Malicious Influence"] = (
        chart_data["contribution"].clip(lower=0)
    )

    chart_data["Benign Influence"] = (
        chart_data["contribution"].clip(upper=0)
    )

    st.bar_chart(
        chart_data.set_index("feature")[
            ["Malicious Influence", "Benign Influence"]
        ],
        color=["#EF4444", "#22C55E"],
        horizontal=True
    )

    st.dataframe(
        indicators,
        use_container_width=True,
        hide_index=True
    )

    st.caption(
        "Red: influence towards malicious. "
        "Green: influence towards benign. "
        "SHAP contributions are raw model scores, "
        "not probability percentages."
    )


def show_features(features):

    st.divider()
    st.subheader("Static File Features")

    feature_df = pd.DataFrame(
        list(features.items()),
        columns=["Feature", "Value"]
    )

    with st.expander("View All Extracted Features"):

        st.dataframe(
            feature_df,
            use_container_width=True,
            hide_index=True
        )


def show_prediction(result):

    prediction = result["prediction"]
    probability = result["malware_probability"]

    if prediction == "Malicious":

        st.error("Potential malware detected.")

    else:

        st.success("Model predicts benign.")

    a, b, c = st.columns(3)

    a.metric("ML Prediction", prediction)

    b.metric(
        "Malware Probability",
        f"{probability:.2f}%"
    )

    c.metric(
        "Features Analysed",
        result.get("feature_count", 23)
    )

    st.progress(
        max(0.0, min(1.0, probability / 100))
    )

    st.caption(
        f"Classification threshold: "
        f"{result['threshold'] * 100:.0f}%"
    )


def show_virustotal(vt):

    st.divider()
    st.subheader("VirusTotal Threat Intelligence")

    status = vt.get("status")

    if status == "found":

        a, b, c, d = st.columns(4)

        a.metric("Malicious", vt.get("malicious", 0))
        b.metric("Suspicious", vt.get("suspicious", 0))
        c.metric("Harmless", vt.get("harmless", 0))
        d.metric("Undetected", vt.get("undetected", 0))

        if vt.get("malicious", 0) > 0:

            st.warning(
                "Antivirus detections reported."
            )

        else:

            st.success(
                "No malicious detections reported."
            )

        engines = vt.get("engine_results", {})

        rows = [
            {
                "Engine": name,
                "Category": details.get("category"),
                "Result": details.get("result")
            }
            for name, details in engines.items()
        ]

        with st.expander("Antivirus Engine Results"):

            engine_df = pd.DataFrame(rows)

            if not engine_df.empty:

                search = st.text_input(
                    "Search antivirus engine",
                    key="vt_engine_search"
                )

                if search:

                    engine_df = engine_df[
                        engine_df["Engine"].str.contains(
                            search,
                            case=False,
                            regex=False,
                            na=False
                        )
                    ]

                st.dataframe(
                    engine_df,
                    use_container_width=True,
                    hide_index=True
                )

            else:

                st.info(
                    "No engine details available."
                )

        st.caption(
            "Antivirus detection counts are not "
            "malware probabilities."
        )

    elif status == "unknown":

        st.info(
            "File hash not found in VirusTotal."
        )

    elif status == "disabled":

        st.info(
            "Offline mode: No external API requests."
        )

    else:

        st.warning(
            "VirusTotal unavailable. "
            "Displaying local ML results only."
        )


# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:

    show_brand()

    st.divider()

    pages = [
        "Overview",
        "Demo Scanner",
        "Model Performance"
    ]

    if not PUBLIC_DEMO:
        pages.insert(1, "Scanner")

    page = st.radio(
        "Navigation",
        pages,
        label_visibility="collapsed"
    )

    if PUBLIC_DEMO:

        st.info("Public Demonstration Mode")

    else:

        st.success("Local Analysis Mode")

    st.divider()

    st.markdown("### System Information")

    st.caption("MODEL VERSION")
    st.write("SentinelX v2.0")

    st.caption("DETECTION ENGINE")
    st.write("LightGBM + SHAP")

    st.caption("THREAT INTELLIGENCE")

    if PUBLIC_DEMO:
        st.write("Disabled in public mode")
    else:
        st.write("VirusTotal")

    st.caption("ANALYSIS METHOD")
    st.write("Static PE Analysis")

    st.divider()

    st.caption("Developed for DefendX")


# ==========================================
# MAIN HEADER
# ==========================================

show_brand()


# ==========================================
# OVERVIEW PAGE
# ==========================================

if page == "Overview":

    st.header("Threat Intelligence Dashboard")

    st.markdown(
        '<div class="section-label">'
        'MODEL PERFORMANCE'
        '</div>',
        unsafe_allow_html=True
    )

    show_metrics()

    st.divider()
    st.subheader("Detection Capabilities")

    a, b, c = st.columns(3)

    with a:

        st.markdown("""
            <div class="feature-card">
                <h3>Machine Learning</h3>
                <p>
                    LightGBM classification using 23 static
                    executable features with calibrated
                    malware probability scoring.
                </p>
            </div>
        """, unsafe_allow_html=True)

    with b:

        st.markdown("""
            <div class="feature-card">
                <h3>Threat Intelligence</h3>
                <p>
                    VirusTotal integration through SHA-256
                    hash lookup without sending the original
                    executable to VirusTotal.
                    Available in local mode.
                </p>
            </div>
        """, unsafe_allow_html=True)

    with c:

        st.markdown("""
            <div class="feature-card">
                <h3>Explainable AI</h3>
                <p>
                    SHAP-based explanations identifying
                    significant features responsible
                    for individual model predictions.
                </p>
            </div>
        """, unsafe_allow_html=True)

    st.divider()
    st.subheader("System Architecture")

    st.graphviz_chart("""
        digraph SentinelX {

            rankdir=TB

            graph [
                bgcolor="#080D17",
                pad="0.4",
                nodesep="0.5",
                ranksep="0.6"
            ]

            node [
                shape=box,
                style="rounded,filled",
                fillcolor="#111827",
                color="#334155",
                fontcolor="#E2E8F0",
                fontname="Arial",
                margin="0.25,0.15"
            ]

            edge [
                color="#22C55E",
                arrowsize=0.8
            ]

            File [label="Executable - Local Only"]
            Demo [label="Pre-extracted Demo Features"]
            Static [label="Static Feature Extraction"]
            Hash [label="SHA-256 Hash"]
            ML [label="LightGBM Model"]
            VT [label="VirusTotal - Local Only"]
            SHAP [label="SHAP Explanation"]
            Risk [label="Threat Assessment"]

            Dashboard [
                label="SentinelX Dashboard",
                color="#22C55E"
            ]

            File -> Static
            File -> Hash
            Static -> ML
            Demo -> ML
            Hash -> VT
            ML -> SHAP
            ML -> Risk
            VT -> Risk
            SHAP -> Dashboard
            Risk -> Dashboard
        }
    """)

    if PUBLIC_DEMO:

        st.info(
            "This public demonstration uses pre-extracted "
            "numerical features. Executable uploads and "
            "external threat intelligence requests are disabled."
        )

    else:

        st.info(
            "SentinelX performs static analysis. "
            "Uploaded executables are never executed."
        )


# ==========================================
# LOCAL SCANNER PAGE
# ==========================================

elif page == "Scanner" and not PUBLIC_DEMO:

    st.header("Malware Scanner")

    mode = st.radio(
        "Detection Mode",
        ["Hybrid Analysis", "Offline ML"],
        horizontal=True
    )

    if mode == "Hybrid Analysis":

        st.caption(
            "Independent ML analysis combined with "
            "VirusTotal threat intelligence."
        )

    else:

        st.caption(
            "Local machine learning without external API requests."
        )

    uploaded = st.file_uploader(
        "Select a Windows executable",
        type=["exe", "dll", "sys"],
        help="Supported PE files. Maximum size: 32 MB."
    )

    if uploaded is not None:

        a, b = st.columns(2)

        a.metric("File Name", uploaded.name)

        b.metric(
            "File Size",
            f"{uploaded.size / 1024:.2f} KB"
        )

        if st.button(
            "Analyse File",
            type="primary",
            use_container_width=True
        ):

            st.session_state.scan_result = None

            if uploaded.size > MAX_FILE_SIZE:

                st.error("Maximum file size is 32 MB.")

            elif uploaded.size == 0:

                st.error("The selected file is empty.")

            else:

                try:

                    with st.spinner(
                        "Running static ML analysis..."
                    ):

                        predict = load_engine()

                        result = predict(
                            uploaded.getvalue()
                        )

                        result["status"] = "completed"

                    vt = {
                        "status": "disabled",
                        "message": "Offline mode enabled."
                    }

                    if mode == "Hybrid Analysis":

                        try:

                            from backend.virustotal import scan_hash

                            with st.spinner(
                                "Retrieving threat intelligence..."
                            ):

                                vt = asyncio.run(
                                    scan_hash(result["sha256"])
                                )

                        except Exception:

                            vt = {
                                "status": "unavailable",
                                "message": "VirusTotal unavailable."
                            }

                    from backend.hybrid import assess_risk

                    assessment = assess_risk(result, vt)

                    st.session_state.scan_result = {
                        "filename": uploaded.name,
                        "mode": mode,
                        "ml": result,
                        "vt": vt,
                        "assessment": assessment
                    }

                except ValueError as error:

                    st.error(str(error))

                except Exception as error:

                    st.error(f"Analysis failed: {error}")


    # ======================================
    # LOCAL SCAN RESULTS
    # ======================================

    saved = st.session_state.scan_result

    if saved is not None:

        result = saved["ml"]
        vt = saved["vt"]
        assessment = saved["assessment"]

        risk = assessment["risk_level"]

        st.divider()
        st.header("Analysis Results")

        st.caption(
            f"File: {saved['filename']} | "
            f"Mode: {saved['mode']}"
        )

        if risk in ["Critical", "High"]:

            st.error(
                f"{risk} Risk — {assessment['reason']}"
            )

        elif risk == "Medium":

            st.warning(
                f"{risk} Risk — {assessment['reason']}"
            )

        elif risk == "Low":

            st.success(
                f"{risk} Risk — {assessment['reason']}"
            )

        else:

            st.info(assessment["reason"])

        st.metric("Combined Risk Level", risk)

        show_prediction(result)

        st.subheader("File Identification")

        st.caption("SHA-256 HASH")

        st.code(result["sha256"])

        show_virustotal(vt)

        show_shap(result)

        show_features(result["features"])

        st.warning(
            "A benign prediction does not guarantee file safety. "
            "SentinelX is a research prototype."
        )

        if st.button(
            "Clear Results",
            use_container_width=True
        ):

            st.session_state.scan_result = None
            st.rerun()


# ==========================================
# PUBLIC DEMO SCANNER
# ==========================================

elif page == "Demo Scanner":

    st.header("Demo Malware Scanner")

    st.info(
        "Analyse pre-extracted executable features "
        "using the trained SentinelX ML model. "
        "No executable uploads or external API requests."
    )

    try:

        samples = load_demo_samples()

    except Exception:

        samples = []
        st.error("Unable to load demonstration samples.")

    if not samples:

        st.warning(
            "No demonstration samples available. "
            "Check demo/samples.json."
        )

    else:

        selected = st.selectbox(
            "Select a demonstration sample",
            range(len(samples)),
            format_func=lambda i: samples[i]["name"]
        )

        sample = samples[selected]

        a, b, c = st.columns(3)

        a.metric(
            "Sample",
            sample["name"]
        )

        b.metric(
            "Expected Class",
            sample.get("expected_class", "Unknown")
        )

        c.metric(
            "Available Features",
            len(sample["features"])
        )

        st.caption(
            "The model performs inference on the selected "
            "feature record. Results are not hardcoded."
        )

        if st.button(
            "Analyse Sample",
            type="primary",
            use_container_width=True
        ):

            st.session_state.demo_result = None

            try:

                with st.spinner(
                    "Running ML inference and SHAP analysis..."
                ):

                    predict_demo = load_demo_engine()

                    result = predict_demo(
                        sample["features"]
                    )

                    result["feature_count"] = len(
                        sample["features"]
                    )

                st.session_state.demo_result = {
                    "index": selected,
                    "sample": sample,
                    "result": result
                }

            except Exception:

                st.error(
                    "Sample analysis failed. "
                    "Check the model and sample feature format."
                )


        # ======================================
        # DEMO RESULTS
        # ======================================

        saved = st.session_state.demo_result

        if saved is not None and saved["index"] == selected:

            result = saved["result"]
            sample = saved["sample"]

            prediction = result["prediction"]

            expected = sample.get(
                "expected_class",
                "Unknown"
            )

            st.divider()
            st.header("Detection Results")

            st.caption(
                f"Sample: {sample['name']}"
            )

            show_prediction(result)

            if expected in ["Benign", "Malicious"]:

                if prediction == expected:

                    st.success(
                        "Prediction matches the expected class."
                    )

                else:

                    st.warning(
                        "Prediction differs from the expected class."
                    )

            show_shap(result)

            show_features(sample["features"])

            st.caption(
                "Demonstration results are individual predictions, "
                "not independent measurements of model accuracy."
            )

            if st.button(
                "Clear Demo Results",
                use_container_width=True
            ):

                st.session_state.demo_result = None
                st.rerun()


# ==========================================
# MODEL PERFORMANCE PAGE
# ==========================================

elif page == "Model Performance":

    st.header("Model Evaluation")

    st.markdown(
        '<div class="section-label">'
        'CLASSIFICATION METRICS'
        '</div>',
        unsafe_allow_html=True
    )

    show_metrics()

    a, b, c, d = st.columns(4)

    a.metric("ROC AUC", "97.19%")
    b.metric("False Positive Rate", "8.14%")
    c.metric("False Negative Rate", "10.90%")
    d.metric("Test Samples", "20,000")

    st.divider()
    st.subheader("Confusion Matrix")

    a, b = st.columns(2)

    a.metric("True Negatives", "9,186")
    b.metric("True Positives", "8,910")

    a, b = st.columns(2)

    a.metric("False Positives", "814")
    b.metric("False Negatives", "1,090")

    matrix = pd.DataFrame(
        [
            [9186, 814],
            [1090, 8910]
        ],
        index=[
            "Actual Benign",
            "Actual Malicious"
        ],
        columns=[
            "Predicted Benign",
            "Predicted Malicious"
        ]
    )

    st.dataframe(
        matrix,
        use_container_width=True
    )

    st.divider()
    st.subheader("Model Comparison")

    comparison = pd.DataFrame({
        "Metric": [
            "Accuracy",
            "Precision",
            "Recall",
            "F1 Score",
            "ROC AUC"
        ],
        "Version 1": [
            86.14,
            83.73,
            89.72,
            86.62,
            94.00
        ],
        "Version 2": [
            90.48,
            91.63,
            89.10,
            90.35,
            97.19
        ]
    })

    st.bar_chart(
        comparison.set_index("Metric"),
        color=["#64748B", "#22C55E"]
    )

    st.dataframe(
        comparison,
        use_container_width=True,
        hide_index=True
    )

    st.divider()
    st.subheader("False Positive Analysis")

    a, b, c = st.columns(3)

    a.metric("Version 1", "1,744")

    b.metric(
        "Version 2",
        "814",
        "-930",
        delta_color="inverse"
    )

    c.metric("FP Reduction", "53.33%")

    false_positives = pd.DataFrame({
        "Model": [
            "Version 1",
            "Version 2"
        ],
        "False Positives": [
            1744,
            814
        ]
    })

    st.bar_chart(
        false_positives.set_index("Model"),
        color="#22C55E"
    )

    st.divider()
    st.subheader("Training Configuration")

    configuration = pd.DataFrame({
        "Parameter": [
            "Dataset",
            "Algorithm",
            "Training subset",
            "Model fitting samples",
            "Calibration samples",
            "Threshold validation samples",
            "Test samples",
            "Static features",
            "Calibration",
            "Classification threshold",
            "Explainability"
        ],
        "Value": [
            "EMBER 2018",
            "LightGBM",
            "100,000",
            "80,000",
            "10,000",
            "10,000",
            "20,000",
            "23",
            "Logistic Regression",
            "0.59",
            "SHAP"
        ]
    })

    st.dataframe(
        configuration,
        use_container_width=True,
        hide_index=True
    )

    st.divider()
    st.subheader("Evaluation Limitations")

    st.info(
        "Metrics are measured on the held-out EMBER test subset. "
        "Version 2 reduced false positives but increased false "
        "negatives from 1,028 to 1,090. The test false positive "
        "rate of 8.14% exceeded the 5% validation target. "
        "Performance on modern real-world files may differ."
    )


# ==========================================
# FOOTER
# ==========================================

st.divider()

st.markdown("""
    <div class="footer">
        SENTINELX v2.0 |
        Explainable AI Malware Detection |
        DefendX
    </div>
""", unsafe_allow_html=True)
