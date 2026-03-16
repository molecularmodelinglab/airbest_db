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
    import db.models  # noqa: F401 — registers model metadata on Base

    with engine.connect() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;"))
        conn.commit()
        log.info("TimescaleDB extension enabled.")

    Base.metadata.create_all(bind=engine)
    log.info("Tables created / verified.")

    with engine.connect() as conn:
        conn.execute(
            text(
                "SELECT create_hypertable("
                "  '\"Measurement\"', "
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
