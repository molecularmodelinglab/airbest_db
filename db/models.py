import uuid
from sqlalchemy import Column, String, Integer, Float, ForeignKey, DateTime, PrimaryKeyConstraint, Index, CheckConstraint, Boolean
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from db.database import Base


class Device(Base):
    __tablename__ = "Device"
    __table_args__ = (
        CheckConstraint(
            "device_version IS NULL OR device_version ~ '^[0-9]+\\.[0-9]+\\.[0-9]+$'",
            name="ck_device_device_version_semver",
        ),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, unique=True, nullable=False)
    location = Column(String(255), nullable=True)
    active_sensors = Column(Integer, nullable=True)
    sensing_medium = Column(String(100), nullable=True)
    sensing_analytes = Column(String(1000), nullable=True)
    microcontroller = Column(String(100), nullable=True)
    firmware_name = Column(String(255), nullable=True)
    firmware_type = Column(String(50), nullable=True)
    firmware_ver = Column(String(100), nullable=True)
    battery_powered = Column(Boolean, nullable=True)
    plug_in = Column(Boolean, nullable=True)
    num_fans = Column(Integer, nullable=True)
    device_version = Column(String(20), nullable=True)

    sensors = relationship("Sensor", back_populates="device", cascade="all, delete-orphan")
    credentials = relationship("DeviceCredential", back_populates="device", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Device id={self.id} location={self.location}>"


class DeviceCredential(Base):
    __tablename__ = "DeviceCredential"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, unique=True, nullable=False)
    device_id = Column(UUID(as_uuid=True), ForeignKey("Device.id", onupdate="NO ACTION", ondelete="CASCADE"), nullable=False)
    key_id = Column(String(32), nullable=False, unique=True)
    secret_hash = Column(String(128), nullable=False)
    label = Column(String(100), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    device = relationship("Device", back_populates="credentials")

    def __repr__(self):
        return f"<DeviceCredential id={self.id} device_id={self.device_id} key_id={self.key_id} active={self.is_active}>"


class Sensor(Base):
    __tablename__ = "Sensor"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, unique=True, nullable=False)
    name = Column(String(255), nullable=False)
    type = Column(String(50), nullable=True)
    device_id = Column(UUID(as_uuid=True), ForeignKey("Device.id", onupdate="NO ACTION", ondelete="NO ACTION"), nullable=False)
    min = Column(Float, nullable=True)
    max = Column(Float, nullable=True)
    num_channels = Column(Integer, nullable=False, default=1)
    is_active = Column(Boolean, nullable=False, default=True)
    installed_at = Column(DateTime(timezone=True), nullable=True)
    retired_at = Column(DateTime(timezone=True), nullable=True)

    device = relationship("Device", back_populates="sensors")
    channels = relationship("Channel", back_populates="sensor", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Sensor id={self.id} name={self.name} channels={self.num_channels} active={self.is_active}>"


class Channel(Base):
    __tablename__ = "Channel"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, unique=True, nullable=False)
    sensor_id = Column(UUID(as_uuid=True), ForeignKey("Sensor.id", onupdate="NO ACTION", ondelete="CASCADE"), nullable=False)
    unit = Column(String(20), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)

    sensor = relationship("Sensor", back_populates="channels")
    measurements = relationship("Measurement", back_populates="channel", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Channel id={self.id} sensor_id={self.sensor_id} unit={self.unit} active={self.is_active}>"


class Measurement(Base):
    __tablename__ = "Measurement"
    __table_args__ = (
        # composite PK keeps created_at as part of the unique key for TimescaleDB compatibility
        PrimaryKeyConstraint("measurement_id", "created_at"),
        Index("ix_measurement_channel_id", "channel_id"),
    )

    measurement_id = Column(UUID(as_uuid=True), default=uuid.uuid4, nullable=False)
    channel_id = Column(UUID(as_uuid=True), ForeignKey("Channel.id", onupdate="NO ACTION", ondelete="NO ACTION"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    value = Column(Float, nullable=False)
    min = Column(Float, nullable=True)
    max = Column(Float, nullable=True)

    channel = relationship("Channel", back_populates="measurements")

    def __repr__(self):
        return f"<Measurement id={self.measurement_id} channel_id={self.channel_id} value={self.value} at={self.created_at}>"
