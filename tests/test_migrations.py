"""Alembic migrations: fresh install, upgrade of a v0.1.x database, and model/migration drift."""

import sqlite3

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from scan_api.db import (
    BASELINE_REVISION,
    MIGRATIONS_DIR,
    Base,
    _alembic_config,
    init_db,
    make_engine,
)
from sqlalchemy import inspect, text


def url(tmp_path, name="m.db"):
    return f"sqlite:///{tmp_path / name}"


def head_revision() -> str:
    cfg = _alembic_config(None)
    return ScriptDirectory(str(MIGRATIONS_DIR), cfg.attributes.get("x")).get_current_head()


def test_fresh_database_gets_the_full_schema_and_is_stamped(tmp_path):
    engine = make_engine(url(tmp_path))
    init_db(engine)
    tables = set(inspect(engine).get_table_names())
    assert {"projects", "scans", "findings", "engine_runs", "alembic_version"} <= tables
    with engine.connect() as c:
        assert c.execute(text("select version_num from alembic_version")).scalar() == (
            head_revision()
        )


def test_models_and_migrations_do_not_drift(tmp_path):
    """If this fails you changed a model without adding a migration."""
    engine = make_engine(url(tmp_path))
    init_db(engine)
    with engine.connect() as c:
        diff = compare_metadata(MigrationContext.configure(c), Base.metadata)
    assert diff == []


def test_v010_database_is_stamped_upgraded_and_keeps_its_data(tmp_path):
    engine = make_engine(url(tmp_path, "old.db"))
    # exactly what v0.1.0 did at startup: create_all with the four tables it had
    v010 = [Base.metadata.tables[n] for n in ("projects", "scans", "findings", "engine_runs")]
    Base.metadata.create_all(engine, tables=v010)
    with engine.begin() as c:
        c.execute(
            text(
                "insert into projects (id, name, path, relative_path, created_at, updated_at) "
                "values ('p1', 'Old', '/ws/old', 'old', '2026-01-01', '2026-01-01')"
            )
        )
    init_db(engine)
    with engine.connect() as c:
        assert c.execute(text("select name from projects where id='p1'")).scalar() == "Old"
        assert c.execute(text("select version_num from alembic_version")).scalar() == (
            head_revision()
        )
    assert "triage" in inspect(engine).get_table_names()  # created by the later revision


def test_database_at_the_baseline_revision_upgrades_in_place(tmp_path):
    engine = make_engine(url(tmp_path, "base.db"))
    with engine.begin() as c:
        command.upgrade(_alembic_config(c), BASELINE_REVISION)
        c.execute(
            text(
                "insert into projects (id, name, path, relative_path, created_at, updated_at) "
                "values ('p1', 'Kept', '/ws/k', 'k', '2026-01-01', '2026-01-01')"
            )
        )
    assert "triage" not in inspect(engine).get_table_names()
    init_db(engine)
    with engine.connect() as c:
        assert c.execute(text("select name from projects")).scalar() == "Kept"
    assert "triage" in inspect(engine).get_table_names()


def test_init_db_is_idempotent(tmp_path):
    engine = make_engine(url(tmp_path))
    init_db(engine)
    init_db(engine)
    with engine.connect() as c:
        assert c.execute(text("select count(*) from alembic_version")).scalar() == 1


def test_database_file_is_plain_sqlite(tmp_path):
    engine = make_engine(url(tmp_path, "p.db"))
    init_db(engine)
    engine.dispose()
    con = sqlite3.connect(tmp_path / "p.db")
    assert con.execute("pragma integrity_check").fetchone()[0] == "ok"
    con.close()
