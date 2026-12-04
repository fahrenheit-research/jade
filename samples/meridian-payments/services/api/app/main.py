from fastapi import FastAPI

from .tokens import issue_merchant_token

app = FastAPI(title="Meridian Payments API (demo)")


@app.post("/v1/sessions/{merchant_id}")
def create_session(merchant_id: str):
    return {"token": issue_merchant_token(merchant_id)}
