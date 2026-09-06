from fastapi import FastAPI, HTTPException, Request, BackgroundTasks
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import time
import uuid
import os
import logging
from typing import List, Optional, Dict, Any
from enhanced_gateway import EnhancedSecurityGateway
from monitoring import SecurityMonitor

app = FastAPI(title="Prompt Firewall — AI Governance Security Gateway")

# Enable CORS for frontend testing
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize backend components
monitor = SecurityMonitor()
gateway = EnhancedSecurityGateway(monitor)

class ScanRequest(BaseModel):
    user_input: str
    user_id: str = "anonymous"
    session_id: Optional[str] = None

class ScanResponse(BaseModel):
    is_safe: bool
    decision: str
    layer: str
    reason: str
    confidence_score: float
    flagged_entity: Optional[str] = None
    response_time_ms: float
    metadata: Dict[str, Any]
    logs: List[Dict[str, Any]]

@app.post("/scan")
async def scan_payload(req: ScanRequest, background_tasks: BackgroundTasks):
    """
    Standardized AI Governance Security Endpoint (Phase 5).
    """
    # The scan_input method in enhanced_gateway implements Phase 2, 3, 4.
    result_data = gateway.scan_input(
        req.user_input, 
        user_id=req.user_id, 
        session_id=req.session_id
    )
    
    is_safe = result_data.get("is_safe", True)
    
    # Final response construction
    response = ScanResponse(
        is_safe=is_safe,
        decision=result_data.get("decision", "APPROVED"),
        layer=result_data.get("layer", "NONE"),
        reason=result_data.get("reason", "OK"),
        confidence_score=result_data.get("confidence_score", 1.0),
        flagged_entity=result_data.get("flagged_entity"),
        response_time_ms=round(result_data.get("response_time_ms", 0.0), 2),
        metadata=result_data.get("metadata", {}),
        logs=result_data.get("logs", [])
    )

    # Return 400 for blocked requests but with the FULL explainability payload
    if not is_safe:
        raise HTTPException(
            status_code=400, 
            detail=response.dict()
        )

    return response

# Standard health check
@app.get("/health")
async def health():
    return {"status": "healthy", "service": "prompt-firewall-gateway"}

# Serve UI Files (Phase 5 Integration)
@app.get("/", include_in_schema=False)
async def read_index():
    return FileResponse('index.html')

# Mount static files (must be last to not override specific routes)
app.mount("/", StaticFiles(directory=".", html=True), name="static")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)