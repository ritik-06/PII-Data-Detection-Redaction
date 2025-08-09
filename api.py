from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
import uvicorn

from pii_detector import PIIDetector
from redactor import TextRedactor, RedactionMode

# Initialize FastAPI app
app = FastAPI(
    title="PII Detection & Redaction API",
    description="Detect and redact Personal Identifiable Information from text",
    version="1.0.0"
)

# Add CORS middleware for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize models (this might take a moment)
print("Loading models...")
detector = PIIDetector()
redactor = TextRedactor()
print("Models loaded successfully!")

# Request/Response models
class PIIRequest(BaseModel):
    text: str
    redaction_mode: Optional[str] = "mask"
    min_confidence: Optional[float] = 0.5

class PIIResponse(BaseModel):
    success: bool
    original_text: str
    redacted_text: str
    entities_found: List[dict]
    redaction_log: List[dict]
    statistics: dict
    message: str

@app.get("/")
async def home():
    """API health check"""
    return {
        "message": "PII Detection & Redaction API is running!",
        "status": "healthy",
        "endpoints": ["/detect-pii", "/health"]
    }

@app.get("/health")
async def health_check():
    """Detailed health check"""
    return {
        "status": "healthy",
        "models_loaded": True,
        "api_version": "1.0.0"
    }

@app.post("/detect-pii", response_model=PIIResponse)
async def detect_and_redact_pii(request: PIIRequest):
    """Main endpoint to detect and redact PII from text"""
    
    try:
        # Validate input
        if not request.text or not request.text.strip():
            raise HTTPException(status_code=400, detail="Text cannot be empty")
        
        # Detect PII entities
        entities = detector.detect_pii_entities(request.text)
        
        # Filter by confidence threshold
        filtered_entities = [
            e for e in entities 
            if e['confidence'] >= request.min_confidence
        ]
        
        # Redact text
        try:
            redaction_mode = RedactionMode(request.redaction_mode)
        except ValueError:
            redaction_mode = RedactionMode.MASK
        
        redacted_text, redaction_log = redactor.redact_text(
            request.text, filtered_entities, redaction_mode
        )
        
        # Generate statistics
        stats = redactor.get_statistics(filtered_entities)
        
        return PIIResponse(
            success=True,
            original_text=request.text,
            redacted_text=redacted_text,
            entities_found=filtered_entities,
            redaction_log=redaction_log,
            statistics=stats,
            message=f"Successfully processed text. Found {len(filtered_entities)} PII entities."
        )
    
    except Exception as e:
        return PIIResponse(
            success=False,
            original_text=request.text,
            redacted_text="",
            entities_found=[],
            redaction_log=[],
            statistics={},
            message=f"Error processing text: {str(e)}"
        )

if __name__ == "__main__":
    print("Starting PII Detection API...")
    print("API will be available at: http://localhost:8000")
    print("API Documentation: http://localhost:8000/docs")
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)