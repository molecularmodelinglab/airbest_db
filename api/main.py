import uuid
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from db.database import get_db, wait_for_db
from db.models import Measurement, Sensor


class IngestPayload(BaseModel):
    sensor_id: uuid.UUID
    value: float = Field(..., description="Measured numeric value")
    created_at: datetime | None = Field(
        default=None,
        description="Optional timestamp (UTC recommended). Defaults to current UTC time.",
    )


app = FastAPI(title="Airbest Sensor Ingest API", version="0.1.0")


@app.on_event("startup")
def startup_check() -> None:
    wait_for_db()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/ingest", status_code=status.HTTP_201_CREATED)
def ingest_measurement(payload: IngestPayload, db: Session = Depends(get_db)) -> dict[str, str]:
    sensor_exists = db.get(Sensor, payload.sensor_id)
    if sensor_exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sensor not found",
        )

    timestamp = payload.created_at or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    measurement = Measurement(
        sensor_id=payload.sensor_id,
        created_at=timestamp,
        value=payload.value,
    )

    db.add(measurement)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate measurement key or invalid relationship",
        ) from exc

    return {
        "message": "measurement ingested",
        "sensor_id": str(payload.sensor_id),
        "created_at": timestamp.isoformat(),
    }