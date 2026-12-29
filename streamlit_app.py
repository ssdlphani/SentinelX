
import asyncio
import streamlit as st
import pandas as pd

st.set_page_config(
    page_title="SentinelX",
    page_icon="🛡️",
    layout="wide"
)

MAX_FILE_SIZE = 32 * 1024 * 1024


@st.cache_resource
def load_engine():
    from backend.predictor import predict_file
    return predict_file


if "scan_result" not in st.session_state:
    st.session_state.scan_result = None


st.title("🛡️ SentinelX")
st.caption("Explainable AI Malware Detection & Threat Intelligence")

st.sidebar.title("SentinelX")
st.sidebar.caption("AI-Powered Cybersecurity")

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Scanner", "Model Performance"]
)

st.sidebar.divider()
st.sidebar.success("Model Version 2.0")
st.sidebar.caption("LightGBM | SHAP | VirusTotal")


# ==========================
# OVERVIEW
# ==========================

if page == "Overview":

    st.header("Threat Intelligence Dashboard")

    a, b, c, d = st.columns(4)

    a.metric("Accuracy", "90.48%")
    b.metric("Precision", "91.63%")
    c.metric("Recall", "89.10%")
    d.metric("F1 Score", "90.35%")

    st.divider()

    st.subheader("Detection Engine")

    a, b, c = st.columns(3)

    with a:
        st.markdown("### Machine Learning")
        st.write(
            "LightGBM classification using "
            "23 static executable features."
        )

    with b:
        st.markdown("### Threat Intelligence")
        st.write(
            "VirusTotal SHA-256 hash lookup "
            "for external threat intelligence."
        )

    with c:
        st.markdown("### Explainable AI")
        st.write(
            "SHAP-based explanations of "
            "individual model predictions."
        )

    st.divider()

    st.subheader("System Architecture")

    st.graphviz_chart("""
        digraph {
            rankdir=TB
            node [shape=box, style=rounded]

            File [label="Uploaded Executable"]
            Static [label="Static Feature Extraction"]
            Hash [label="SHA-256 Hash"]
            ML [label="LightGBM Model"]
            VT [label="VirusTotal"]
            SHAP [label="SHAP Explanation"]
            Risk [label="Threat Assessment"]
            Dashboard [label="SentinelX Dashboard"]

            File -> Static
            File -> Hash
            Static -> ML
            Hash -> VT
            ML -> SHAP
            ML -> Risk
            VT -> Risk
            SHAP -> Dashboard
            Risk -> Dashboard
        }
    """)

    st.info(
        "SentinelX performs static analysis. "
        "Uploaded executables are never executed."
    )


# ==========================
# MALWARE SCANNER
# ==========================

elif page == "Scanner":

    st.header("Malware Scanner")

    mode = st.radio(
        "Detection Mode",
        ["Hybrid Analysis", "Offline ML"],
        horizontal=True
    )

    if mode == "Hybrid Analysis":
        st.caption(
            "Local machine learning and VirusTotal hash lookup."
        )
    else:
        st.caption(
            "Local machine learning without external API requests."
        )

    uploaded = st.file_uploader(
        "Select a Windows executable",
        type=["exe", "dll", "sys"]
    )

    if uploaded is not None:

        a, b = st.columns(2)

        a.write(f"**Filename:** {uploaded.name}")
        b.write(f"**Size:** {uploaded.size / 1024:.2f} KB")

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
                    with st.spinner("Running ML analysis..."):

                        predict = load_engine()
                        result = predict(uploaded.getvalue())
                        result["status"] = "completed"

                    vt = {
                        "status": "disabled",
                        "message": "Offline mode enabled."
                    }

                    if mode == "Hybrid Analysis":

                        try:
                            from backend.virustotal import scan_hash

                            with st.spinner("Checking VirusTotal..."):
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

    # ==========================
    # SCAN RESULTS
    # ==========================

    saved = st.session_state.scan_result

    if saved is not None:

        result = saved["ml"]
        vt = saved["vt"]
        assessment = saved["assessment"]

        prediction = result["prediction"]
        probability = result["malware_probability"]
        risk = assessment["risk_level"]

        st.divider()
        st.header("Analysis Results")

        st.caption(
            f"File: {saved['filename']} | Mode: {saved['mode']}"
        )

        if risk in ["Critical", "High"]:
            st.error(f"{risk} Risk — {assessment['reason']}")

        elif risk == "Medium":
            st.warning(f"{risk} Risk — {assessment['reason']}")

        elif risk == "Low":
            st.success(f"{risk} Risk — {assessment['reason']}")

        else:
            st.info(assessment["reason"])

        a, b, c, d = st.columns(4)

        a.metric("Risk Level", risk)
        b.metric("ML Prediction", prediction)
        c.metric("Malware Probability", f"{probability:.2f}%")
        d.metric("Features Analysed", result["feature_count"])

        st.progress(probability / 100)

        st.caption(
            f"Classification threshold: "
            f"{result['threshold'] * 100:.0f}%"
        )

        st.subheader("SHA-256 Hash")
        st.code(result["sha256"])

        # ==========================
        # VIRUSTOTAL
        # ==========================

        st.divider()
        st.subheader("VirusTotal Threat Intelligence")

        if vt["status"] == "found":

            a, b, c, d = st.columns(4)

            a.metric("Malicious", vt["malicious"])
            b.metric("Suspicious", vt["suspicious"])
            c.metric("Harmless", vt["harmless"])
            d.metric("Undetected", vt["undetected"])

            if vt["malicious"] > 0:
                st.warning("Antivirus detections reported.")
            else:
                st.success("No malicious detections reported.")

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

                    search = st.text_input("Search antivirus engine")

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
                    st.info("No engine details available.")

            st.caption(
                "Antivirus detection counts are not "
                "malware probabilities."
            )

        elif vt["status"] == "unknown":
            st.info("File hash not found in VirusTotal.")

        elif vt["status"] == "disabled":
            st.info("Offline mode: No external API requests.")

        else:
            st.warning(
                "VirusTotal unavailable. "
                "Displaying local ML results only."
            )

        # ==========================
        # EXPLAINABLE AI
        # ==========================

        st.divider()
        st.subheader("Explainable AI — SHAP")

        st.write(
            "The most significant features influencing "
            "the model's prediction."
        )

        indicators = pd.DataFrame(result["indicators"])

        st.bar_chart(
            indicators.set_index("feature")["contribution"]
        )

        st.dataframe(
            indicators,
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            "Positive contributions push the prediction towards "
            "malicious; negative contributions towards benign. "
            "SHAP contributions are raw model scores, not percentages."
        )

        # ==========================
        # STATIC FEATURES
        # ==========================

        st.divider()
        st.subheader("Static File Analysis")

        features = pd.DataFrame(
            list(result["features"].items()),
            columns=["Feature", "Value"]
        )

        with st.expander("View All Extracted Features"):
            st.dataframe(
                features,
                use_container_width=True,
                hide_index=True
            )

        st.warning(
            "A benign prediction does not guarantee file safety. "
            "SentinelX is a research prototype, not a replacement "
            "for professional antivirus software."
        )

        if st.button("Clear Results"):
            st.session_state.scan_result = None
            st.rerun()


# ==========================
# MODEL PERFORMANCE
# ==========================

elif page == "Model Performance":

    st.header("Model Evaluation")

    a, b, c, d = st.columns(4)

    a.metric("Accuracy", "90.48%")
    b.metric("Precision", "91.63%")
    c.metric("Recall", "89.10%")
    d.metric("F1 Score", "90.35%")

    a, b, c, d = st.columns(4)

    a.metric("ROC AUC", "97.19%")
    b.metric("False Positive Rate", "8.14%")
    c.metric("False Negative Rate", "10.90%")
    d.metric("Test Samples", "20,000")

    st.divider()
    st.subheader("Confusion Matrix")

    matrix = pd.DataFrame(
        [[9186, 814], [1090, 8910]],
        index=["Actual Benign", "Actual Malicious"],
        columns=["Predicted Benign", "Predicted Malicious"]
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
            86.14, 83.73, 89.72, 86.62, 94.00
        ],
        "Version 2": [
            90.48, 91.63, 89.10, 90.35, 97.19
        ]
    })

    st.bar_chart(comparison.set_index("Metric"))

    st.dataframe(
        comparison,
        use_container_width=True,
        hide_index=True
    )

    st.divider()
    st.subheader("False Positive Analysis")

    a, b, c = st.columns(3)

    a.metric("Version 1", "1,744")
    b.metric("Version 2", "814", "-930")
    c.metric("FP Reduction", "53.33%")

    false_positives = pd.DataFrame({
        "Model": ["Version 1", "Version 2"],
        "False Positives": [1744, 814]
    })

    st.bar_chart(
        false_positives.set_index("Model")
    )

    st.subheader("Training Configuration")

    configuration = pd.DataFrame({
        "Parameter": [
            "Dataset",
            "Algorithm",
            "Training subset",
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

    st.info(
        "Metrics are from the held-out EMBER test subset. "
        "Version 2 reduced false positives but increased false "
        "negatives from 1,028 to 1,090. Performance on modern "
        "real-world files may differ."
    )


# ==========================
# FOOTER
# ==========================

st.divider()

st.caption(
    "SentinelX v2.0 | Explainable AI Malware Detection "
    "| DefendX"
)
