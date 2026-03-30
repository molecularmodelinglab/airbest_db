import uuid
import hmac
import hashlib
import os
import secrets
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from db.database import get_db, wait_for_db
from db.models import Device, DeviceCredential, Measurement, Sensor


SEMVER_PATTERN = r"^\d+\.\d+\.\d+$"
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY")
PROVISIONER_API_KEY = os.getenv("PROVISIONER_API_KEY")
SECURITY_ADMIN_API_KEY = os.getenv("SECURITY_ADMIN_API_KEY")
DEVICE_KEY_PEPPER = os.getenv("DEVICE_KEY_PEPPER")

CORS_ALLOWED_ORIGINS = os.getenv("CORS_ALLOWED_ORIGINS")
ALLOW_NULL_ORIGIN = os.getenv("ALLOW_NULL_ORIGIN", "false").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
DEFAULT_CORS_ALLOWED_ORIGINS = [
    "http://localhost",
    "http://localhost:8000",
    "http://localhost:8001",
    "http://127.0.0.1",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8001",
]

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def normalize_timestamp(timestamp: datetime | None) -> datetime:
    value = timestamp or utcnow()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def is_semver(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 3:
        return False
    return all(part.isdigit() for part in parts)


def hash_device_secret(secret: str) -> str:
    digest = hashlib.sha256(f"{secret}:{DEVICE_KEY_PEPPER}".encode("utf-8")).hexdigest()
    return digest


def validate_runtime_config() -> None:
    missing: list[str] = []
    if not DEVICE_KEY_PEPPER:
        missing.append("DEVICE_KEY_PEPPER")
    if not (PROVISIONER_API_KEY or ADMIN_API_KEY):
        missing.append("PROVISIONER_API_KEY (or ADMIN_API_KEY)")
    if not (SECURITY_ADMIN_API_KEY or ADMIN_API_KEY):
        missing.append("SECURITY_ADMIN_API_KEY (or ADMIN_API_KEY)")
    if missing:
        raise RuntimeError(f"Missing required environment variables: {', '.join(missing)}")


def parse_origin_values(value: str | list[str] | None) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        trimmed = value.strip()
        if not trimmed:
            return []
        # Support both comma-separated strings and JSON-like array strings.
        if trimmed.startswith("[") and trimmed.endswith("]"):
            trimmed = trimmed[1:-1]
        parts = trimmed.split(",")
    else:
        parts = value

    cleaned: list[str] = []
    for origin in parts:
        candidate = str(origin).strip().strip('"').strip("'")
        if candidate:
            cleaned.append(candidate)
    return cleaned


def get_allowed_origins() -> list[str]:
    configured = parse_origin_values(CORS_ALLOWED_ORIGINS)
    if configured:
        origins = configured
    else:
        defaults_from_env = parse_origin_values(os.getenv("DEFAULT_CORS_ALLOWED_ORIGINS"))
        origins = defaults_from_env if defaults_from_env else DEFAULT_CORS_ALLOWED_ORIGINS.copy()

    if ALLOW_NULL_ORIGIN and "null" not in origins:
        origins.append("null")

    return origins


def build_api_key() -> tuple[str, str, str]:
    key_id = secrets.token_urlsafe(12)
    secret = secrets.token_urlsafe(32)
    api_key = f"{key_id}.{secret}"
    return key_id, secret, api_key


def parse_api_key_from_headers(x_device_key: str | None, authorization: str | None) -> str | None:
    if x_device_key:
        return x_device_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def validate_semver_field(field_name: str, value: str | None) -> None:
    if value is None:
        return
    if not is_semver(value):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"{field_name} must use semantic format A.B.C",
        )


def validate_sensor_thresholds(name: str, minimum: float | None, maximum: float | None) -> None:
    if minimum is not None and maximum is not None and maximum < minimum:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Sensor '{name}' has max lower than min",
        )


def refresh_active_sensor_count(db: Session, device_id: uuid.UUID) -> None:
    active_count = (
        db.query(Sensor)
        .filter(Sensor.device_id == device_id, Sensor.is_active.is_(True))
        .count()
    )
    device = db.get(Device, device_id)
    if device is not None:
        device.active_sensors = active_count


def _matches_secret(provided: str | None, expected: str | None) -> bool:
    return bool(provided and expected and hmac.compare_digest(provided, expected))


def require_provisioner(
    x_provisioner_key: str | None = Header(default=None, alias="X-Provisioner-Key"),
    x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
) -> None:
    if _matches_secret(x_provisioner_key, PROVISIONER_API_KEY) or _matches_secret(x_admin_key, ADMIN_API_KEY):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing provisioner key",
    )


def require_security_admin(
    x_security_admin_key: str | None = Header(default=None, alias="X-Security-Admin-Key"),
    x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
) -> None:
    if _matches_secret(x_security_admin_key, SECURITY_ADMIN_API_KEY) or _matches_secret(x_admin_key, ADMIN_API_KEY):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing security-admin key",
    )


def get_authenticated_credential(
    db: Session = Depends(get_db),
    x_device_key: str | None = Header(default=None, alias="X-Device-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> DeviceCredential:
    raw_key = parse_api_key_from_headers(x_device_key=x_device_key, authorization=authorization)
    if not raw_key or "." not in raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid device API key",
        )

    key_id, secret = raw_key.split(".", 1)
    credential = db.query(DeviceCredential).filter(DeviceCredential.key_id == key_id).first()
    if credential is None or not credential.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device credential is invalid or inactive",
        )

    now = utcnow()
    if credential.expires_at is not None and credential.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device credential has expired",
        )

    candidate_hash = hash_device_secret(secret)
    if not hmac.compare_digest(candidate_hash, credential.secret_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device credential is invalid",
        )

    return credential


class IngestPayload(BaseModel):
    sensor_id: uuid.UUID
    value: float = Field(..., description="Measured numeric value")
    created_at: datetime | None = Field(
        default=None,
        description="Optional timestamp (UTC recommended). Defaults to current UTC time.",
    )


class SensorRegistrationPayload(BaseModel):
    id: uuid.UUID | None = None
    name: str = Field(..., min_length=1, max_length=255)
    unit: str | None = Field(default=None, max_length=10)
    type: str | None = Field(default=None, max_length=50)
    firmware_version: str | None = Field(default=None, max_length=20)
    min: float | None = None
    max: float | None = None


class DeviceRegistrationPayload(BaseModel):
    id: uuid.UUID | None = None
    location: str | None = Field(default=None, max_length=255)
    hardware_version: str | None = Field(default=None, max_length=20)
    sensors: list[SensorRegistrationPayload] = Field(default_factory=list)
    key_label: str | None = Field(default="bootstrap", max_length=100)
    key_expires_at: datetime | None = None


class DeviceRegistrationResponse(BaseModel):
    device_id: uuid.UUID
    key_id: str
    api_key: str
    note: str


class DeviceCredentialIssuePayload(BaseModel):
    label: str | None = Field(default="rotation", max_length=100)
    expires_at: datetime | None = None


class DeviceCredentialIssueResponse(BaseModel):
    device_id: uuid.UUID
    key_id: str
    api_key: str
    note: str


class SensorCreatePayload(BaseModel):
    id: uuid.UUID | None = None
    name: str = Field(..., min_length=1, max_length=255)
    unit: str | None = Field(default=None, max_length=10)
    type: str | None = Field(default=None, max_length=50)
    firmware_version: str | None = Field(default=None, max_length=20)
    min: float | None = None
    max: float | None = None
    replaces_sensor_id: uuid.UUID | None = None


class SensorLifecycleResponse(BaseModel):
    sensor_id: uuid.UUID
    device_id: uuid.UUID
    is_active: bool
    installed_at: datetime | None
    retired_at: datetime | None
    message: str


app = FastAPI(
    title="Airbest Sensor API",
    version="0.1.0",
    description=(
        "API for provisioning devices, managing sensor lifecycle, rotating device keys, "
        "and ingesting measurements from field devices."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Admin-Key",
        "X-Device-Key",
        "X-Provisioner-Key",
        "X-Security-Admin-Key",
    ],
)


@app.on_event("startup")
def startup_check() -> None:
    validate_runtime_config()
    wait_for_db()


@app.get(
    "/health",
    summary="Health check",
    description="Returns service liveness status for monitoring and startup checks.",
    tags=["System"],
)
def health() -> dict[str, str]:
    """Simple health endpoint used by operators and container probes."""
    return {"status": "ok"}


@app.post(
    "/devices/register",
    response_model=DeviceRegistrationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register device and bootstrap first key",
    description=(
        "Provisioner endpoint that creates a device, optionally creates initial sensors, and returns "
        "a one-time API key for hardware provisioning. Use header X-Provisioner-Key, or X-Admin-Key "
        "if super-admin mode is enabled."
    ),
    tags=["Provisioner", "Devices"],
    responses={
        201: {"description": "Device created and bootstrap key issued."},
        401: {"description": "Missing or invalid provisioner key."},
        409: {"description": "Conflicting device/sensor IDs or key ID collision."},
        422: {"description": "Invalid semantic version or sensor thresholds."},
    },
)
def register_device(
    payload: DeviceRegistrationPayload,
    _provisioner: None = Depends(require_provisioner),
    db: Session = Depends(get_db),
) -> DeviceRegistrationResponse:
    """Provision a new device identity and initial sensor inventory."""
    validate_semver_field("hardware_version", payload.hardware_version)
    now = utcnow()
    for sensor in payload.sensors:
        validate_semver_field("firmware_version", sensor.firmware_version)
        validate_sensor_thresholds(sensor.name, sensor.min, sensor.max)

    device = Device(
        id=payload.id or uuid.uuid4(),
        location=payload.location,
        active_sensors=len(payload.sensors),
        hardware_version=payload.hardware_version,
    )
    db.add(device)

    for sensor_payload in payload.sensors:
        db.add(
            Sensor(
                id=sensor_payload.id or uuid.uuid4(),
                name=sensor_payload.name,
                unit=sensor_payload.unit,
                type=sensor_payload.type,
                firmware_version=sensor_payload.firmware_version,
                device_id=device.id,
                min=sensor_payload.min,
                max=sensor_payload.max,
                is_active=True,
                installed_at=now,
                retired_at=None,
            )
        )

    key_id, secret, api_key = build_api_key()
    credential = DeviceCredential(
        device_id=device.id,
        key_id=key_id,
        secret_hash=hash_device_secret(secret),
        label=payload.key_label,
        is_active=True,
        created_at=utcnow(),
        expires_at=normalize_timestamp(payload.key_expires_at) if payload.key_expires_at else None,
        last_used_at=None,
    )
    db.add(credential)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to register device due to conflicting IDs or keys",
        ) from exc

    return DeviceRegistrationResponse(
        device_id=device.id,
        key_id=key_id,
        api_key=api_key,
        note="Store this key securely on the device. It is shown only once.",
    )


@app.post(
    "/devices/{device_id}/sensors",
    response_model=SensorLifecycleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add sensor to an existing device",
    description=(
        "Provisioner endpoint to add a sensor after initial onboarding. Optionally set "
        "replaces_sensor_id to retire a previous sensor and preserve replacement lineage. "
        "Use header X-Provisioner-Key, or X-Admin-Key in super-admin mode."
    ),
    tags=["Provisioner", "Sensors"],
    responses={
        201: {"description": "Sensor added and marked active."},
        401: {"description": "Missing or invalid provisioner key."},
        404: {"description": "Device or replacement sensor not found."},
        409: {"description": "Conflicting sensor ID."},
        422: {"description": "Invalid semantic version or sensor thresholds."},
    },
)
def add_sensor_to_device(
    device_id: uuid.UUID,
    payload: SensorCreatePayload,
    _provisioner: None = Depends(require_provisioner),
    db: Session = Depends(get_db),
) -> SensorLifecycleResponse:
    """Add or replace a sensor while keeping historical sensor identity records."""
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    validate_semver_field("firmware_version", payload.firmware_version)
    validate_sensor_thresholds(payload.name, payload.min, payload.max)

    now = utcnow()
    if payload.replaces_sensor_id is not None:
        replaced_sensor = db.get(Sensor, payload.replaces_sensor_id)
        if replaced_sensor is None or replaced_sensor.device_id != device_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Replacement sensor not found for device",
            )
        if replaced_sensor.is_active:
            replaced_sensor.is_active = False
            replaced_sensor.retired_at = now

    sensor = Sensor(
        id=payload.id or uuid.uuid4(),
        name=payload.name,
        unit=payload.unit,
        type=payload.type,
        firmware_version=payload.firmware_version,
        device_id=device_id,
        min=payload.min,
        max=payload.max,
        is_active=True,
        installed_at=now,
        retired_at=None,
    )
    db.add(sensor)
    refresh_active_sensor_count(db, device_id)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to add sensor due to conflicting IDs",
        ) from exc

    message = "Sensor added"
    if payload.replaces_sensor_id is not None:
        message = f"Sensor added and replaced {payload.replaces_sensor_id}"

    return SensorLifecycleResponse(
        sensor_id=sensor.id,
        device_id=device_id,
        is_active=sensor.is_active,
        installed_at=sensor.installed_at,
        retired_at=sensor.retired_at,
        message=message,
    )


@app.post(
    "/sensors/{sensor_id}/retire",
    response_model=SensorLifecycleResponse,
    status_code=status.HTTP_200_OK,
    summary="Retire sensor",
    description=(
        "Provisioner endpoint to mark a sensor inactive while preserving history. "
        "Retired sensors cannot ingest new measurements. Use header X-Provisioner-Key, "
        "or X-Admin-Key in super-admin mode."
    ),
    tags=["Provisioner", "Sensors"],
    responses={
        200: {"description": "Sensor retired."},
        401: {"description": "Missing or invalid provisioner key."},
        404: {"description": "Sensor not found."},
    },
)
def retire_sensor(
    sensor_id: uuid.UUID,
    _provisioner: None = Depends(require_provisioner),
    db: Session = Depends(get_db),
) -> SensorLifecycleResponse:
    """Set a sensor to inactive state and record retirement timestamp."""
    sensor = db.get(Sensor, sensor_id)
    if sensor is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")

    if sensor.is_active:
        sensor.is_active = False
        sensor.retired_at = utcnow()

    refresh_active_sensor_count(db, sensor.device_id)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to retire sensor",
        ) from exc

    return SensorLifecycleResponse(
        sensor_id=sensor.id,
        device_id=sensor.device_id,
        is_active=sensor.is_active,
        installed_at=sensor.installed_at,
        retired_at=sensor.retired_at,
        message="Sensor retired",
    )


@app.get(
    "/devices/{device_id}/sensors",
    status_code=status.HTTP_200_OK,
    summary="List sensors for a device",
    description=(
        "Provisioner endpoint to fetch active and historical sensors for a device. "
        "Use include_inactive=false to return only active sensors. Use header X-Provisioner-Key, "
        "or X-Admin-Key in super-admin mode."
    ),
    tags=["Provisioner", "Sensors"],
    responses={
        200: {"description": "Sensor list returned."},
        401: {"description": "Missing or invalid provisioner key."},
        404: {"description": "Device not found."},
    },
)
def list_device_sensors(
    device_id: uuid.UUID,
    include_inactive: bool = True,
    _provisioner: None = Depends(require_provisioner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Return per-device sensor lineage data for operations and analytics."""
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    query = db.query(Sensor).filter(Sensor.device_id == device_id)
    if not include_inactive:
        query = query.filter(Sensor.is_active.is_(True))

    sensors = query.order_by(Sensor.installed_at.asc().nullsfirst()).all()
    return {
        "device_id": str(device_id),
        "active_sensors": device.active_sensors,
        "total_sensors": len(sensors),
        "sensors": [
            {
                "id": str(sensor.id),
                "name": sensor.name,
                "unit": sensor.unit,
                "type": sensor.type,
                "firmware_version": sensor.firmware_version,
                "is_active": sensor.is_active,
                "installed_at": sensor.installed_at.isoformat() if sensor.installed_at else None,
                "retired_at": sensor.retired_at.isoformat() if sensor.retired_at else None,
            }
            for sensor in sensors
        ],
    }


@app.post(
    "/devices/{device_id}/keys/issue",
    response_model=DeviceCredentialIssueResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue additional device key",
    description=(
        "Security-admin endpoint to create an additional API key for a device. "
        "Use this for zero-downtime key rotation. Use header X-Security-Admin-Key, "
        "or X-Admin-Key in super-admin mode."
    ),
    tags=["Security Admin", "Credentials"],
    responses={
        201: {"description": "New key issued."},
        401: {"description": "Missing or invalid security-admin key."},
        404: {"description": "Device not found."},
        409: {"description": "Credential issuance conflict."},
    },
)
def issue_device_key(
    device_id: uuid.UUID,
    payload: DeviceCredentialIssuePayload,
    _security_admin: None = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> DeviceCredentialIssueResponse:
    """Create a new active key for a device without revoking existing keys."""
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    key_id, secret, api_key = build_api_key()
    credential = DeviceCredential(
        device_id=device.id,
        key_id=key_id,
        secret_hash=hash_device_secret(secret),
        label=payload.label,
        is_active=True,
        created_at=utcnow(),
        expires_at=normalize_timestamp(payload.expires_at) if payload.expires_at else None,
        last_used_at=None,
    )
    db.add(credential)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to issue device key",
        ) from exc

    return DeviceCredentialIssueResponse(
        device_id=device.id,
        key_id=key_id,
        api_key=api_key,
        note="Rotate safely by deploying this key first, then revoke old keys later.",
    )


@app.post(
    "/devices/{device_id}/keys/{key_id}/revoke",
    status_code=status.HTTP_200_OK,
    summary="Revoke device key",
    description=(
        "Security-admin endpoint to deactivate a specific key by key_id. "
        "Best used after a replacement key is confirmed in the field. Use header "
        "X-Security-Admin-Key, or X-Admin-Key in super-admin mode."
    ),
    tags=["Security Admin", "Credentials"],
    responses={
        200: {"description": "Credential revoked."},
        401: {"description": "Missing or invalid security-admin key."},
        404: {"description": "Credential not found."},
    },
)
def revoke_device_key(
    device_id: uuid.UUID,
    key_id: str,
    _security_admin: None = Depends(require_security_admin),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Deactivate a key so it can no longer authenticate ingest requests."""
    credential = (
        db.query(DeviceCredential)
        .filter(DeviceCredential.device_id == device_id, DeviceCredential.key_id == key_id)
        .first()
    )
    if credential is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")

    credential.is_active = False
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Unable to revoke key") from exc

    return {"message": "Credential revoked", "device_id": str(device_id), "key_id": key_id}


@app.post(
    "/ingest",
    status_code=status.HTTP_201_CREATED,
    summary="Ingest measurement",
    description=(
        "Device endpoint to write a single measurement. Requires device API key and "
        "enforces that the sensor belongs to the authenticated device and is active."
    ),
    tags=["Ingest"],
    responses={
        201: {"description": "Measurement ingested."},
        401: {"description": "Missing/invalid/expired device key."},
        403: {"description": "Device not allowed for this sensor."},
        404: {"description": "Sensor not found."},
        409: {"description": "Duplicate measurement key or inactive sensor."},
    },
)
def ingest_measurement(
    payload: IngestPayload,
    credential: DeviceCredential = Depends(get_authenticated_credential),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Persist one sensor measurement for the authenticated device."""
    sensor = db.get(Sensor, payload.sensor_id)
    if sensor is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sensor not found",
        )

    if sensor.device_id != credential.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device is not allowed to write for this sensor",
        )

    if not sensor.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Sensor is retired or inactive",
        )

    timestamp = normalize_timestamp(payload.created_at)

    measurement = Measurement(
        sensor_id=payload.sensor_id,
        created_at=timestamp,
        value=payload.value,
    )

    credential.last_used_at = utcnow()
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
        "device_id": str(credential.device_id),
        "sensor_id": str(payload.sensor_id),
        "created_at": timestamp.isoformat(),
    }