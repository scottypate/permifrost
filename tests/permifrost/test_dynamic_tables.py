import pytest

from permifrost.snowflake_connector import SnowflakeConnector
from permifrost.snowflake_grants import SnowflakeGrantsGenerator

ROLE = "functional_role"
SPEC_DBS = {"database_1", "database_2", "shared_database_1"}
SHARED_DBS = {"shared_database_1"}


@pytest.fixture
def patch_conn(mocker):
    """Patch the connector so no Snowflake connection is needed."""
    mocker.patch.object(SnowflakeConnector, "__init__", lambda x: None)

    def _patch(dynamic_tables=(), tables=(), schemas=("database_1.schema_1",)):
        mocker.patch.object(
            SnowflakeConnector, "show_dynamic_tables", return_value=list(dynamic_tables)
        )
        mocker.patch.object(
            SnowflakeConnector, "show_schemas", return_value=list(schemas)
        )
        # SHOW TABLES may list dynamic tables too; the tests pass them here
        # to prove a named dynamic table is never granted ON TABLE.
        mocker.patch.object(
            SnowflakeConnector, "show_tables", return_value=list(tables)
        )
        mocker.patch.object(SnowflakeConnector, "show_views", return_value=[])

    return _patch


def generate(grants_to_role, read=(), write=(), only_new=True, dynamic_only=True):
    generator = SnowflakeGrantsGenerator(grants_to_role, {})
    commands = generator.generate_table_and_view_grants(
        ROLE, {"read": list(read), "write": list(write)}, SHARED_DBS, SPEC_DBS
    )
    return sorted(
        c["sql"]
        for c in commands
        if not (only_new and c["already_granted"])
        and (not dynamic_only or " dynamic table" in c["sql"])
    )


class TestDynamicTableGrants:
    def test_schema_wildcard_grants_all_and_future(self, patch_conn):
        patch_conn()
        assert generate({}, read=["database_1.schema_1.*"]) == [
            "GRANT select ON ALL dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT select ON FUTURE dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
        ]

    def test_database_wildcard_grants_database_and_each_schema(self, patch_conn):
        patch_conn(schemas=["database_1.schema_1", "database_1.schema_2"])
        assert generate({}, read=["database_1.*.*"]) == [
            "GRANT select ON ALL dynamic tables IN database database_1 "
            "TO ROLE functional_role",
            "GRANT select ON ALL dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT select ON ALL dynamic tables IN schema database_1.schema_2 "
            "TO ROLE functional_role",
            "GRANT select ON FUTURE dynamic tables IN database database_1 "
            "TO ROLE functional_role",
            "GRANT select ON FUTURE dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT select ON FUTURE dynamic tables IN schema database_1.schema_2 "
            "TO ROLE functional_role",
        ]

    def test_wildcard_keeps_table_and_view_grants(self, patch_conn):
        patch_conn()
        sql = generate({}, read=["database_1.schema_1.*"], dynamic_only=False)
        assert (
            "GRANT select ON FUTURE tables IN schema database_1.schema_1 "
            "TO ROLE functional_role"
        ) in sql
        assert (
            "GRANT select ON FUTURE views IN schema database_1.schema_1 "
            "TO ROLE functional_role"
        ) in sql

    def test_write_grants_select_on_dynamic_tables(self, patch_conn):
        patch_conn()
        assert generate({}, write=["database_1.schema_1.*"]) == [
            "GRANT select ON ALL dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT select ON FUTURE dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
        ]

    def test_read_and_write_of_same_entry_grant_once(self, patch_conn):
        patch_conn()
        sql = generate(
            {}, read=["database_1.schema_1.*"], write=["database_1.schema_1.*"]
        )
        assert len(sql) == 2

    def test_named_dynamic_table(self, patch_conn):
        dt = "database_1.schema_1.arr_dt"
        patch_conn(dynamic_tables=[dt], tables=[dt])
        assert generate({}, read=[dt], dynamic_only=False) == [
            "GRANT select ON dynamic table database_1.schema_1.arr_dt "
            "TO ROLE functional_role"
        ]

    def test_named_dynamic_table_with_write_is_not_granted_table_dml(self, patch_conn):
        dt = "database_1.schema_1.arr_dt"
        patch_conn(dynamic_tables=[dt], tables=[dt])
        assert generate({}, read=[dt], write=[dt], dynamic_only=False) == [
            "GRANT select ON dynamic table database_1.schema_1.arr_dt "
            "TO ROLE functional_role"
        ]

    def test_named_regular_table_is_unchanged(self, patch_conn):
        patch_conn(tables=["database_1.schema_1.t"])
        assert generate({}, read=["database_1.schema_1.t"], dynamic_only=False) == [
            "GRANT select ON table database_1.schema_1.t TO ROLE functional_role"
        ]

    def test_missing_named_dynamic_table_is_not_granted(self, patch_conn):
        patch_conn(dynamic_tables=["database_1.schema_1.other_dt"])
        assert generate({}, read=["database_1.schema_1.arr_dt"]) == []

    def test_shared_database_is_skipped(self, patch_conn):
        patch_conn()
        assert generate({}, read=["shared_database_1.schema_1.*"]) == []

    def test_already_granted_future_is_flagged(self, patch_conn):
        patch_conn()
        granted = {
            ROLE: {"select": {"dynamic_table": ["database_1.schema_1.<dynamic_table>"]}}
        }
        assert generate(granted, read=["database_1.schema_1.*"]) == []

    def test_wildcard_only_spec_makes_no_show_dynamic_tables_call(self, patch_conn):
        patch_conn()
        generate({}, read=["database_1.*.*", "database_1.schema_1.*"])
        SnowflakeConnector.show_dynamic_tables.assert_not_called()


class TestDynamicTableRevokes:
    def test_undeclared_future_grant_is_revoked(self, patch_conn):
        patch_conn()
        granted = {
            ROLE: {"select": {"dynamic_table": ["database_1.schema_1.<dynamic_table>"]}}
        }
        assert generate(granted) == [
            "REVOKE select ON FUTURE dynamic tables IN schema database_1.schema_1 "
            "FROM ROLE functional_role"
        ]

    def test_undeclared_database_future_grant_is_revoked(self, patch_conn):
        patch_conn()
        granted = {ROLE: {"select": {"dynamic_table": ["database_1.<dynamic_table>"]}}}
        assert generate(granted, read=["database_1.schema_1.*"]) == [
            "GRANT select ON ALL dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT select ON FUTURE dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "REVOKE select ON FUTURE dynamic tables IN database database_1 "
            "FROM ROLE functional_role",
        ]

    def test_undeclared_dynamic_table_is_revoked(self, patch_conn):
        patch_conn()
        granted = {ROLE: {"select": {"dynamic_table": ["database_1.schema_2.old_dt"]}}}
        assert generate(granted, read=["database_1.schema_1.*"]) == [
            "GRANT select ON ALL dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT select ON FUTURE dynamic tables IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "REVOKE select ON dynamic table database_1.schema_2.old_dt "
            "FROM ROLE functional_role",
        ]

    def test_dynamic_table_covered_by_wildcard_is_kept(self, patch_conn):
        patch_conn()
        granted = {
            ROLE: {
                "select": {
                    "dynamic_table": [
                        "database_1.schema_1.<dynamic_table>",
                        "database_1.schema_1.arr_dt",
                    ]
                }
            }
        }
        assert generate(granted, read=["database_1.schema_1.*"]) == []

    def test_grants_outside_spec_databases_are_ignored(self, patch_conn):
        patch_conn()
        granted = {ROLE: {"select": {"dynamic_table": ["other_db.s.dt"]}}}
        assert generate(granted) == []

    def test_dynamic_table_rows_do_not_leak_into_table_revokes(self, patch_conn):
        """A DT grant is revoked as a dynamic table, never as a table."""
        patch_conn()
        granted = {ROLE: {"select": {"dynamic_table": ["database_1.schema_1.dt"]}}}
        assert generate(granted, dynamic_only=False) == [
            "REVOKE select ON dynamic table database_1.schema_1.dt "
            "FROM ROLE functional_role"
        ]


class TestDynamicTableConnector:
    @pytest.fixture
    def conn(self, mocker, monkeypatch):
        for key in ("USER", "PASSWORD", "ACCOUNT", "DATABASE", "ROLE", "WAREHOUSE"):
            monkeypatch.setenv(f"PERMISSION_BOT_{key}", "TEST")
        mocker.patch("sqlalchemy.create_engine")
        conn = SnowflakeConnector()
        conn.run_query = mocker.MagicMock()
        return conn

    def test_show_dynamic_tables(self, conn, mocker):
        mocker.patch.object(
            conn.run_query(),
            "fetchall",
            return_value=[
                {
                    "database_name": "DATABASE_1",
                    "schema_name": "SCHEMA_1",
                    "name": "ARR_DT",
                },
                {
                    "database_name": "DATABASE_1",
                    "schema_name": "SCHEMA_1",
                    "name": "CaseSensitive",
                },
            ],
        )
        assert conn.show_dynamic_tables(schema="database_1.schema_1") == [
            "database_1.schema_1.arr_dt",
            'database_1.schema_1."CaseSensitive"',
        ]
        conn.run_query.assert_has_calls(
            [mocker.call("SHOW DYNAMIC TABLES IN SCHEMA database_1.schema_1")]
        )

    @pytest.mark.parametrize("granted_on", ["DYNAMIC_TABLE", "DYNAMIC TABLE"])
    def test_grants_to_role_keys_dynamic_tables_apart_from_tables(
        self, conn, mocker, granted_on
    ):
        mocker.patch.object(
            conn.run_query(),
            "fetchall",
            return_value=[
                {
                    "privilege": "SELECT",
                    "granted_on": granted_on,
                    "name": "DATABASE_1.SCHEMA_1.ARR_DT",
                },
                {
                    "privilege": "SELECT",
                    "granted_on": "TABLE",
                    "name": "DATABASE_1.SCHEMA_1.A_TABLE",
                },
            ],
        )
        assert conn.show_grants_to_role("some_role") == {
            "select": {
                "dynamic_table": ["database_1.schema_1.arr_dt"],
                "table": ["database_1.schema_1.a_table"],
            }
        }

    @pytest.mark.parametrize("grant_on", ["TABLE", "DYNAMIC TABLE", "dynamic_table"])
    @pytest.mark.parametrize("future", ["<DYNAMIC_TABLE>", "<DYNAMIC TABLE>"])
    def test_future_grants_are_keyed_by_marker_not_grant_on(
        self, conn, mocker, grant_on, future
    ):
        """A <DYNAMIC_TABLE> row is never filed under `table`, whatever grant_on says."""
        mocker.patch.object(
            conn.run_query(),
            "fetchall",
            return_value=[
                {
                    "grant_to": "ROLE",
                    "grantee_name": "SOME_ROLE",
                    "privilege": "SELECT",
                    "grant_on": grant_on,
                    "name": f"DATABASE_1.SCHEMA_1.{future}",
                },
                {
                    "grant_to": "ROLE",
                    "grantee_name": "SOME_ROLE",
                    "privilege": "SELECT",
                    "grant_on": "TABLE",
                    "name": "DATABASE_1.SCHEMA_1.<TABLE>",
                },
            ],
        )
        assert conn.show_future_grants(schema="database_1.schema_1") == {
            "some_role": {
                "select": {
                    "dynamic_table": ["database_1.schema_1.<dynamic_table>"],
                    "table": ["database_1.schema_1.<table>"],
                }
            }
        }

    @pytest.mark.parametrize("future", ["<DYNAMIC_TABLE>", "<DYNAMIC TABLE>"])
    def test_future_grants_are_normalized(self, conn, mocker, future):
        mocker.patch.object(
            conn.run_query(),
            "fetchall",
            return_value=[
                {
                    "grant_to": "ROLE",
                    "grantee_name": "SOME_ROLE",
                    "privilege": "SELECT",
                    "grant_on": "DYNAMIC_TABLE",
                    "name": f"DATABASE_1.SCHEMA_1.{future}",
                }
            ],
        )
        assert conn.show_future_grants(schema="database_1.schema_1") == {
            "some_role": {
                "select": {"dynamic_table": ["database_1.schema_1.<dynamic_table>"]}
            }
        }
