from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from packet_analyser import analyse_capture

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}


app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {"message": "API is running"}

@app.get("/api/health")
def health_check():
    return {"status": "healthy"}

@app.post("/api/analyse")
async def analyse_file(file: UploadFile = File(...)):
    ext = Path(file.filename).suffix.lower()

    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Invalid file type. Only .pcap and .pcapng files are allowed.")

    temp_path = None

    try:
        with NamedTemporaryFile(suffix=ext, delete=False) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(await file.read())

        results = analyse_capture(str(temp_path))
        print("Analyser imported from:", analyse_capture.__code__.co_filename)
        print("Result type:", type(results))
        print("Result is None:", results is None)

        return {"filename": Path(file.filename).name, "results": results}

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"An error occurred while processing the file: {str(e)}")
    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()  # Delete the temporary file after using (cheeky cybersec)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)