import uuid
from sqlalchemy import Column, String, Integer, Float, ForeignKey, DateTime, PrimaryKeyConstraint, Index
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from db.database import Base


class Device(Base):
    __tablename__ = "Device"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, unique=True, nullable=False)
    location = Column(String(255), nullable=True)
    active_sensors = Column(Integer, nullable=True)

    sensors = relationship("Sensor", back_populates="device", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Device id={self.id} location={self.location}>"


class Sensor(Base):
    __tablename__ = "Sensor"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, unique=True, nullable=False)
    name = Column(String(255), nullable=False)
    unit = Column(String(10), nullable=False)
    type = Column(String(50), nullable=True)
    device_id = Column(UUID(as_uuid=True), ForeignKey("Device.id", onupdate="NO ACTION", ondelete="NO ACTION"), nullable=False)
    min = Column(Float, nullable=True)
    max = Column(Float, nullable=True)

    device = relationship("Device", back_populates="sensors")
    measurements = relationship("Measurement", back_populates="sensor", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Sensor id={self.id} name={self.name} unit={self.unit}>"


class Measurement(Base):
    __tablename__ = "Measurement"
    __table_args__ = (
        # composite PK required by TimescaleDB — time column must be part of the key
        PrimaryKeyConstraint("sensor_id", "created_at"),
        # secondary index for queries filtered by sensor alone
        Index("ix_measurement_sensor_id", "sensor_id"),
    )

    sensor_id = Column(UUID(as_uuid=True), ForeignKey("Sensor.id", onupdate="NO ACTION", ondelete="NO ACTION"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    value = Column(Float, nullable=False)

    sensor = relationship("Sensor", back_populates="measurements")

    def __repr__(self):
        return f"<Measurement sensor_id={self.sensor_id} value={self.value} at={self.created_at}>"
