CREATE TABLE IF NOT EXISTS "Device" (
	"id" uuid NOT NULL UNIQUE,
	"location" varchar(255),
	"active_sensors" int,
	"sensing_medium" varchar(100),
	"sensing_analytes" varchar(1000),
	"microcontroller" varchar(100),
	"firmware_name" varchar(255),
	"firmware_type" varchar(50),
	"firmware_ver" varchar(100),
	"battery_powered" boolean,
	"plug_in" boolean,
	"num_fans" int,
	"device_version" varchar(20),
	CONSTRAINT "ck_device_device_version_semver" CHECK ("device_version" IS NULL OR "device_version" ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
	PRIMARY KEY("id")
);


CREATE TABLE IF NOT EXISTS "Sensor" (
	"id" uuid NOT NULL UNIQUE,
	"name" varchar(255) NOT NULL,
	"type" varchar(50),
	"device_id" uuid NOT NULL,
	"min" float,
	"max" float,
	"num_channels" int NOT NULL DEFAULT 1,
	"is_active" boolean NOT NULL DEFAULT TRUE,
	"installed_at" TIMESTAMPTZ,
	"retired_at" TIMESTAMPTZ,
	PRIMARY KEY("id")
);


CREATE TABLE IF NOT EXISTS "Channel" (
	"id" uuid NOT NULL UNIQUE,
	"sensor_id" uuid NOT NULL,
	"unit" varchar(20),
	"is_active" boolean NOT NULL DEFAULT TRUE,
	PRIMARY KEY("id")
);


CREATE TABLE IF NOT EXISTS "DeviceCredential" (
	"id" uuid NOT NULL UNIQUE,
	"device_id" uuid NOT NULL,
	"key_id" varchar(32) NOT NULL UNIQUE,
	"secret_hash" varchar(128) NOT NULL,
	"label" varchar(100),
	"is_active" boolean NOT NULL,
	"created_at" TIMESTAMPTZ NOT NULL,
	"expires_at" TIMESTAMPTZ,
	"last_used_at" TIMESTAMPTZ,
	PRIMARY KEY("id")
);


CREATE TABLE IF NOT EXISTS "Measurement" (
	"measurement_id" uuid NOT NULL,
	"channel_id" uuid NOT NULL,
	"created_at" TIMESTAMPTZ NOT NULL,
	"value" float NOT NULL,
	"min" float,
	"max" float,
	PRIMARY KEY("measurement_id", "created_at")
);


CREATE INDEX IF NOT EXISTS "ix_channel_sensor_id" ON "Channel" ("sensor_id");
CREATE INDEX IF NOT EXISTS "ix_measurement_channel_id" ON "Measurement" ("channel_id");


ALTER TABLE "Sensor"
ADD FOREIGN KEY("device_id") REFERENCES "Device"("id")
ON UPDATE NO ACTION ON DELETE NO ACTION;
ALTER TABLE "Channel"
ADD FOREIGN KEY("sensor_id") REFERENCES "Sensor"("id")
ON UPDATE NO ACTION ON DELETE CASCADE;
ALTER TABLE "DeviceCredential"
ADD FOREIGN KEY("device_id") REFERENCES "Device"("id")
ON UPDATE NO ACTION ON DELETE CASCADE;
ALTER TABLE "Measurement"
ADD FOREIGN KEY("channel_id") REFERENCES "Channel"("id")
ON UPDATE NO ACTION ON DELETE NO ACTION;