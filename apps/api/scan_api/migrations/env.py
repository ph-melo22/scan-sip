"""Alembic environment. The connection is handed in by ``scan_api.db.init_db``."""

from alembic import context
from scan_api.db import Base

target_metadata = Base.metadata


def run_migrations_online() -> None:
    connection = context.config.attributes["connection"]
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=True,  # SQLite-friendly ALTERs for future migrations
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


run_migrations_online()
