
CREATE TABLE IF NOT EXISTS "Device" (
	"id" uuid NOT NULL UNIQUE,
	"location" varchar(255),
	"active_sensors" int,
	"hardware_version" varchar(20),
	CONSTRAINT "ck_device_hardware_version_semver" CHECK ("hardware_version" IS NULL OR "hardware_version" ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
	PRIMARY KEY("id")
);


CREATE TABLE IF NOT EXISTS "Sensor" (
	"id" uuid NOT NULL UNIQUE,
	"name" varchar(255) NOT NULL,
	"unit" char(10) NOT NULL,
	"type" char(50),
	"firmware_version" varchar(20),
	"device_id" uuid NOT NULL,
	"min" float,
	"max" float,
	"is_active" boolean NOT NULL DEFAULT TRUE,
	"installed_at" TIMESTAMPTZ,
	"retired_at" TIMESTAMPTZ,
	CONSTRAINT "ck_sensor_firmware_version_semver" CHECK ("firmware_version" IS NULL OR "firmware_version" ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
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
	"sensor_id" uuid NOT NULL UNIQUE,
	"created_at" TIMESTAMPTZ NOT NULL,
	"value" float NOT NULL,
	PRIMARY KEY("sensor_id")
);


ALTER TABLE "Sensor"
ADD FOREIGN KEY("device_id") REFERENCES "Device"("id")
ON UPDATE NO ACTION ON DELETE NO ACTION;
ALTER TABLE "DeviceCredential"
ADD FOREIGN KEY("device_id") REFERENCES "Device"("id")
ON UPDATE NO ACTION ON DELETE CASCADE;
ALTER TABLE "Measurement"
ADD FOREIGN KEY("sensor_id") REFERENCES "Sensor"("id")
ON UPDATE NO ACTION ON DELETE NO ACTION;