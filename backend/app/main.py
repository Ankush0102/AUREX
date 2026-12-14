from fastapi import FastAPI

from app.modules.users.router import router as users_router

app = FastAPI(
    title="AUREX API",
    description="Personal AI Assistant - Backend API",
    version="0.1.0",
)


@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "application": "AUREX",
        "version": "0.1.0",
    }


app.include_router(users_router, prefix="/api/v1")
