from fastapi import FastAPI

app = FastAPI(
    title="SentinelX",
    description="Explainable AI Malware Detection",
    version="0.1.0"
)


@app.get("/")
def home():
    return {
        "application": "SentinelX",
        "version": "0.1.0",
        "status": "online"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}