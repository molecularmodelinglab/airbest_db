import os
import time
import logging
from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

POSTGRES_USER = os.getenv("POSTGRES_USER", "airbest")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "airbest_secret")
POSTGRES_HOST = os.getenv("POSTGRES_HOST", "localhost")
POSTGRES_PORT = os.getenv("POSTGRES_PORT", "5434")
POSTGRES_DB = os.getenv("POSTGRES_DB", "airbest_db")

DATABASE_URL = (
    f"postgresql+psycopg2://{POSTGRES_USER}:{POSTGRES_PASSWORD}"
    f"@{POSTGRES_HOST}:{POSTGRES_PORT}/{POSTGRES_DB}"
)

engine = create_engine(DATABASE_URL, echo=False)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def wait_for_db(retries: int = 10, delay: float = 3.0) -> None:
    """Block until the database is reachable or raise after max retries."""
    for attempt in range(1, retries + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            log.info("Database is ready.")
            return
        except OperationalError as exc:
            log.warning("DB not ready (attempt %d/%d): %s", attempt, retries, exc.orig)
            if attempt == retries:
                raise
            time.sleep(delay)


def get_db():
    """Dependency / context manager that yields a DB session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_tables() -> None:
    """Create all tables and configure TimescaleDB (all steps idempotent)."""
    import db.models as models

    with engine.connect() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;"))
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS pgcrypto;"))
        conn.commit()
        log.info("TimescaleDB and pgcrypto extensions enabled.")

    models.Base.metadata.create_all(bind=engine)
    log.info("Tables created / verified.")

    with engine.connect() as conn:
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (
                        SELECT 1
                        FROM information_schema.columns
                        WHERE table_schema = 'public'
                          AND table_name = 'Device'
                          AND column_name = 'hardware_version'
                    )
                    AND NOT EXISTS (
                        SELECT 1
                        FROM information_schema.columns
                        WHERE table_schema = 'public'
                          AND table_name = 'Device'
                          AND column_name = 'device_version'
                    ) THEN
                        ALTER TABLE "Device" RENAME COLUMN hardware_version TO device_version;
                    END IF;
                END
                $$;
                """
            )
        )

        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS sensing_medium VARCHAR(100);'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS sensing_analytes VARCHAR(1000);'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS microcontroller VARCHAR(100);'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS firmware_name VARCHAR(255);'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS firmware_type VARCHAR(50);'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS firmware_ver VARCHAR(100);'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS battery_powered BOOLEAN;'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS plug_in BOOLEAN;'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS num_fans INTEGER;'))
        conn.execute(text('ALTER TABLE "Device" ADD COLUMN IF NOT EXISTS device_version VARCHAR(20);'))

        conn.execute(text('ALTER TABLE "Device" DROP CONSTRAINT IF EXISTS ck_device_hardware_version_semver;'))
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_constraint
                        WHERE conname = 'ck_device_device_version_semver'
                    ) THEN
                        ALTER TABLE "Device"
                        ADD CONSTRAINT ck_device_device_version_semver
                        CHECK (
                            device_version IS NULL
                            OR device_version ~ '^[0-9]+\\.[0-9]+\\.[0-9]+$'
                        );
                    END IF;
                END
                $$;
                """
            )
        )

        conn.execute(text('ALTER TABLE "Sensor" ADD COLUMN IF NOT EXISTS num_channels INTEGER NOT NULL DEFAULT 1;'))
        conn.execute(text('ALTER TABLE "Sensor" ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;'))
        conn.execute(text('ALTER TABLE "Sensor" ADD COLUMN IF NOT EXISTS installed_at TIMESTAMPTZ;'))
        conn.execute(text('ALTER TABLE "Sensor" ADD COLUMN IF NOT EXISTS retired_at TIMESTAMPTZ;'))
        conn.execute(text('ALTER TABLE "Sensor" DROP CONSTRAINT IF EXISTS ck_sensor_firmware_version_semver;'))
        conn.execute(text('ALTER TABLE "Sensor" DROP COLUMN IF EXISTS firmware_version;'))
        conn.execute(text('ALTER TABLE "Sensor" DROP COLUMN IF EXISTS unit;'))

        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS "Channel" (
                    "id" uuid NOT NULL UNIQUE,
                    "sensor_id" uuid NOT NULL,
                    "unit" varchar(20),
                    "is_active" boolean NOT NULL DEFAULT TRUE,
                    PRIMARY KEY("id")
                );
                """
            )
        )
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (
                        SELECT 1
                        FROM pg_constraint
                        WHERE conrelid = '"Channel"'::regclass
                          AND contype = 'f'
                          AND confrelid = '"Sensor"'::regclass
                    ) THEN
                        ALTER TABLE "Channel"
                        ADD CONSTRAINT channel_sensor_id_fkey
                        FOREIGN KEY("sensor_id") REFERENCES "Sensor"("id")
                        ON UPDATE NO ACTION ON DELETE CASCADE;
                    END IF;
                END
                $$;
                """
            )
        )
        conn.execute(text('CREATE INDEX IF NOT EXISTS "ix_channel_sensor_id" ON "Channel" ("sensor_id");'))

        conn.execute(
            text(
                """
                INSERT INTO "Channel" ("id", "sensor_id", "unit", "is_active")
                SELECT gen_random_uuid(), s.id, NULL, TRUE
                FROM "Sensor" s
                WHERE NOT EXISTS (
                    SELECT 1 FROM "Channel" c WHERE c.sensor_id = s.id
                );
                """
            )
        )
        conn.execute(
            text(
                """
                UPDATE "Sensor" s
                SET num_channels = channel_counts.cnt
                FROM (
                    SELECT sensor_id, COUNT(*)::INTEGER AS cnt
                    FROM "Channel"
                    GROUP BY sensor_id
                ) channel_counts
                WHERE channel_counts.sensor_id = s.id;
                """
            )
        )
        conn.execute(text('UPDATE "Sensor" SET num_channels = 1 WHERE num_channels IS NULL OR num_channels < 1;'))
        conn.commit()
        log.info("Device/Sensor/Channel schema updates ready.")

    with engine.connect() as conn:
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (
                        SELECT 1
                        FROM information_schema.columns
                        WHERE table_schema = 'public'
                          AND table_name = 'Measurement'
                          AND column_name = 'sensor_id'
                    ) THEN
                        CREATE TABLE IF NOT EXISTS "Measurement_new" (
                            "measurement_id" uuid NOT NULL,
                            "channel_id" uuid NOT NULL,
                            "created_at" TIMESTAMPTZ NOT NULL,
                            "value" double precision NOT NULL,
                            "min" double precision,
                            "max" double precision,
                            PRIMARY KEY("measurement_id", "created_at")
                        );

                        IF NOT EXISTS (
                            SELECT 1
                            FROM pg_constraint
                            WHERE conname = 'measurement_new_channel_id_fkey'
                        ) THEN
                            ALTER TABLE "Measurement_new"
                            ADD CONSTRAINT measurement_new_channel_id_fkey
                            FOREIGN KEY("channel_id") REFERENCES "Channel"("id")
                            ON UPDATE NO ACTION ON DELETE NO ACTION;
                        END IF;

                        CREATE INDEX IF NOT EXISTS "ix_measurement_channel_id"
                        ON "Measurement_new" ("channel_id");

                        INSERT INTO "Measurement_new" (
                            "measurement_id", "channel_id", "created_at", "value", "min", "max"
                        )
                        SELECT
                            gen_random_uuid(),
                            c.id,
                            m.created_at,
                            m.value,
                            s.min,
                            s.max
                        FROM "Measurement" m
                        JOIN "Sensor" s ON s.id = m.sensor_id
                        JOIN LATERAL (
                            SELECT c1.id
                            FROM "Channel" c1
                            WHERE c1.sensor_id = s.id
                            ORDER BY c1.id
                            LIMIT 1
                        ) c ON TRUE;

                        DROP TABLE "Measurement";
                        ALTER TABLE "Measurement_new" RENAME TO "Measurement";
                    END IF;
                END
                $$;
                """
            )
        )

        conn.execute(text('ALTER TABLE "Measurement" ADD COLUMN IF NOT EXISTS measurement_id UUID;'))
        conn.execute(text('ALTER TABLE "Measurement" ADD COLUMN IF NOT EXISTS channel_id UUID;'))
        conn.execute(text('ALTER TABLE "Measurement" ADD COLUMN IF NOT EXISTS min DOUBLE PRECISION;'))
        conn.execute(text('ALTER TABLE "Measurement" ADD COLUMN IF NOT EXISTS max DOUBLE PRECISION;'))
        conn.execute(text('UPDATE "Measurement" SET measurement_id = gen_random_uuid() WHERE measurement_id IS NULL;'))
        conn.execute(text('ALTER TABLE "Measurement" DROP COLUMN IF EXISTS sensor_id;'))

        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (
                        SELECT 1
                        FROM pg_constraint
                        WHERE conname = 'measurement_new_channel_id_fkey'
                          AND conrelid = '"Measurement"'::regclass
                                        )
                                        AND NOT EXISTS (
                                                SELECT 1
                                                FROM pg_constraint
                                                WHERE conname = 'measurement_channel_id_fkey'
                                                    AND conrelid = '"Measurement"'::regclass
                                        ) THEN
                        ALTER TABLE "Measurement"
                        RENAME CONSTRAINT measurement_new_channel_id_fkey TO measurement_channel_id_fkey;
                    END IF;

                    IF NOT EXISTS (
                        SELECT 1
                        FROM pg_constraint
                        WHERE conrelid = '"Measurement"'::regclass
                          AND contype = 'f'
                          AND confrelid = '"Channel"'::regclass
                    ) THEN
                        ALTER TABLE "Measurement"
                        ADD CONSTRAINT measurement_channel_id_fkey
                        FOREIGN KEY("channel_id") REFERENCES "Channel"("id")
                        ON UPDATE NO ACTION ON DELETE NO ACTION;
                    END IF;
                END
                $$;
                """
            )
        )
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (
                        SELECT 1
                        FROM pg_constraint
                        WHERE conrelid = '"Measurement"'::regclass
                          AND contype = 'p'
                    ) THEN
                        ALTER TABLE "Measurement"
                        ADD CONSTRAINT "Measurement_pkey" PRIMARY KEY ("measurement_id", "created_at");
                    END IF;
                END
                $$;
                """
            )
        )
        conn.execute(text('CREATE INDEX IF NOT EXISTS "ix_measurement_channel_id" ON "Measurement" ("channel_id");'))
        conn.commit()
        log.info("Measurement schema migration complete.")

    with engine.connect() as conn:
        conn.execute(
            text(
                "SELECT create_hypertable("
                "  '\"Measurement\"'::regclass, "
                "  by_range('created_at'), "
                "  if_not_exists => TRUE"
                ");"
            )
        )
        conn.commit()
        log.info("Measurement hypertable ready.")


if __name__ == "__main__":
    wait_for_db()
    create_tables()
