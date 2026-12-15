"""Standalone PostgreSQL background worker entrypoint for TrustGate AI."""

import signal
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy.orm import Session

from trustgate.core.config import get_settings
from trustgate.core.logging import configure_logging
from trustgate.jobs.worker import run_worker_loop
from trustgate.persistence.db import create_db_engine, create_session_factory


def main() -> int:
    settings = get_settings()
    configure_logging(settings.log_level)
    engine = create_db_engine(settings.database_url)
    if engine is None:
        print("DATABASE_URL is not configured.", file=sys.stderr)
        return 1
    factory = create_session_factory(engine)
    if factory is None:
        engine.dispose()
        print("Failed to initialize database session factory.", file=sys.stderr)
        return 1

    stop_event = threading.Event()

    def _handle_signal(signum: int, frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    @contextmanager
    def _tx_session() -> Iterator[Session]:
        with factory.begin() as session:
            yield session

    try:
        run_worker_loop(session_factory=_tx_session, stop_event=stop_event)
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
