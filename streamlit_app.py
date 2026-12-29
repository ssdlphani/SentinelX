import streamlit as st
import pandas as pd

st.set_page_config(
    page_title="SentinelX",
    page_icon="🛡️",
    layout="wide"
)

@st.cache_resource
def load_engine():
    from backend.predictor import predict_file
    return predict_file

st.title("🛡️ SentinelX")
st.caption("Explainable AI Malware Detection & Threat Intelligence")

st.sidebar.title("SentinelX")

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Scanner", "Model Performance"]
)

if page == "Overview":
    st.header("Threat Intelligence Dashboard")

    a, b, c, d = st.columns(4)

    a.metric("Accuracy", "90.48%")
    b.metric("Precision", "91.63%")
    c.metric("Recall", "89.10%")
    d.metric("F1 Score", "90.35%")

    st.subheader("Detection Engine")
    st.write("LightGBM + SHAP")

    st.success("Local ML detection available")

elif page == "Scanner":
    st.header("Malware Scanner")

    uploaded = st.file_uploader(
        "Select a Windows executable",
        type=["exe", "dll", "sys"]
    )

    if uploaded is not None:
        st.write("Filename:", uploaded.name)
        st.write("Size:", uploaded.size, "bytes")

        if st.button("Analyse File", type="primary"):

            if uploaded.size > 32 * 1024 * 1024:
                st.error("Maximum file size is 32 MB.")

            else:
                try:
                    with st.spinner("Analysing file..."):
                        predict = load_engine()
                        result = predict(uploaded.getvalue())

                    prediction = result["prediction"]
                    probability = result["malware_probability"]

                    if prediction == "Malicious":
                        st.error("Potential malware detected")
                    else:
                        st.success("Model predicts benign")

                    a, b, c = st.columns(3)

                    a.metric("Prediction", prediction)
                    b.metric("Malware Probability", f"{probability:.2f}%")
                    c.metric("Features Analysed", result["feature_count"])

                    st.progress(probability / 100)

                    st.subheader("SHA-256")
                    st.code(result["sha256"])

                    st.subheader("Significant Detection Indicators")

                    indicators = pd.DataFrame(result["indicators"])

                    st.dataframe(
                        indicators,
                        use_container_width=True,
                        hide_index=True
                    )

                    st.bar_chart(
                        indicators.set_index("feature")["contribution"]
                    )

                    with st.expander("Extracted File Features"):
                        st.json(result["features"])

                    st.caption(
                        "Static analysis only. "
                        "A benign prediction does not guarantee file safety."
                    )

                except ValueError as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(f"Analysis failed: {error}")

elif page == "Model Performance":
    st.header("Model Evaluation")

    a, b, c = st.columns(3)

    a.metric("ROC AUC", "97.19%")
    b.metric("False Positive Rate", "8.14%")
    c.metric("Test Samples", "20,000")

    st.subheader("Confusion Matrix")

    matrix = pd.DataFrame(
        [[9186, 814], [1090, 8910]],
        index=["Actual Benign", "Actual Malicious"],
        columns=["Predicted Benign", "Predicted Malicious"]
    )

    st.dataframe(matrix, use_container_width=True)

    st.caption("Evaluation on the held-out EMBER test subset.")