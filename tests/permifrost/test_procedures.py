import pytest
import yaml

from permifrost.entities import EntityGenerator
from permifrost.snowflake_connector import SnowflakeConnector
from permifrost.snowflake_grants import SnowflakeGrantsGenerator
from permifrost.spec_file_loader import ensure_valid_schema

ROLE = "functional_role"
SPEC_DBS = {"database_1", "database_2", "shared_database_1"}
SHARED_DBS = {"shared_database_1"}


@pytest.fixture(autouse=True)
def no_connection(mocker):
    """The grants generator builds a connector; never connect."""
    mocker.patch.object(SnowflakeConnector, "__init__", lambda x: None)


def generate(grants_to_role, procedures, only_new=True):
    generator = SnowflakeGrantsGenerator(grants_to_role, {})
    commands = generator.generate_procedure_grants(
        ROLE, procedures, SHARED_DBS, SPEC_DBS
    )
    return sorted(c["sql"] for c in commands if not (only_new and c["already_granted"]))


def usage(*names):
    return {ROLE: {"usage": {"procedure": list(names)}}}


class TestProcedureGrants:
    def test_schema_wildcard_grants_all_and_future(self):
        assert generate({}, ["database_1.schema_1.*"]) == [
            "GRANT usage ON ALL procedures IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT usage ON FUTURE procedures IN schema database_1.schema_1 "
            "TO ROLE functional_role",
        ]

    def test_all_grant_is_unconditional(self):
        granted = usage("database_1.schema_1.<procedure>", "database_1.schema_1.*")
        assert generate(granted, ["database_1.schema_1.*"]) == [
            "GRANT usage ON ALL procedures IN schema database_1.schema_1 "
            "TO ROLE functional_role"
        ]

    def test_future_grant_is_flagged_when_present(self):
        generator = SnowflakeGrantsGenerator(
            usage("database_1.schema_1.<procedure>"), {}
        )
        commands = generator.generate_procedure_grants(
            ROLE, ["database_1.schema_1.*"], SHARED_DBS, SPEC_DBS
        )
        flags = {
            c["sql"].split(" ON ")[1].split()[0]: c["already_granted"] for c in commands
        }
        assert flags == {"FUTURE": True, "ALL": False}

    def test_multiple_schemas(self):
        assert generate({}, ["database_1.schema_1.*", "database_2.schema_2.*"]) == [
            "GRANT usage ON ALL procedures IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT usage ON ALL procedures IN schema database_2.schema_2 "
            "TO ROLE functional_role",
            "GRANT usage ON FUTURE procedures IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT usage ON FUTURE procedures IN schema database_2.schema_2 "
            "TO ROLE functional_role",
        ]

    def test_shared_database_is_skipped(self):
        assert generate({}, ["shared_database_1.schema_1.*"]) == []


class TestProcedureRevokes:
    def test_undeclared_schema_is_revoked_once(self):
        granted = usage(
            "database_1.schema_2.*", "database_1.schema_2.*", "database_1.schema_1.*"
        )
        assert generate(granted, ["database_1.schema_1.*"]) == [
            "GRANT usage ON ALL procedures IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "GRANT usage ON FUTURE procedures IN schema database_1.schema_1 "
            "TO ROLE functional_role",
            "REVOKE usage ON ALL procedures IN schema database_1.schema_2 "
            "FROM ROLE functional_role",
        ]

    def test_undeclared_future_grant_is_revoked(self):
        granted = usage("database_1.schema_2.<procedure>")
        assert generate(granted, []) == [
            "REVOKE usage ON FUTURE procedures IN schema database_1.schema_2 "
            "FROM ROLE functional_role"
        ]

    def test_all_and_future_revoked_separately(self):
        granted = usage("database_1.schema_2.<procedure>", "database_1.schema_2.*")
        assert generate(granted, []) == [
            "REVOKE usage ON ALL procedures IN schema database_1.schema_2 "
            "FROM ROLE functional_role",
            "REVOKE usage ON FUTURE procedures IN schema database_1.schema_2 "
            "FROM ROLE functional_role",
        ]

    def test_declared_schema_is_kept(self):
        granted = usage("database_1.schema_1.*", "database_1.schema_1.<procedure>")
        assert not [
            s for s in generate(granted, ["database_1.schema_1.*"]) if "REVOKE" in s
        ]

    def test_revoked_when_no_procedures_declared(self):
        assert generate(usage("database_1.schema_1.*"), []) == [
            "REVOKE usage ON ALL procedures IN schema database_1.schema_1 "
            "FROM ROLE functional_role"
        ]

    def test_ownership_and_other_privileges_are_never_touched(self):
        granted = {
            ROLE: {
                "ownership": {"procedure": ["database_1.schema_1.*"]},
                "usage": {"function": ["database_1.schema_1.*"]},
            }
        }
        assert generate(granted, []) == []

    def test_databases_outside_spec_and_shared_are_ignored(self):
        granted = usage("other_db.s.*", "shared_database_1.s.*")
        assert generate(granted, []) == []

    def test_procedure_rows_do_not_leak_into_table_handling(self, mocker):
        mocker.patch.object(SnowflakeConnector, "__init__", lambda x: None)
        mocker.patch.object(SnowflakeConnector, "show_tables", return_value=[])
        mocker.patch.object(SnowflakeConnector, "show_views", return_value=[])
        generator = SnowflakeGrantsGenerator(usage("database_1.schema_1.*"), {})
        assert (
            generator.generate_table_and_view_grants(
                ROLE, {"read": [], "write": []}, SHARED_DBS, SPEC_DBS
            )
            == []
        )


def spec(procedures):
    return yaml.safe_load(
        yaml.safe_dump(
            {
                "version": "1.0",
                "databases": [{"database_1": {"shared": False}}],
                "roles": [
                    {
                        "runner": {
                            "privileges": {
                                "databases": {"read": ["database_1"]},
                                "procedures": procedures,
                            }
                        }
                    }
                ],
            }
        )
    )


class TestProcedureSpec:
    def test_valid_spec(self):
        s = spec({"read": ["database_1.schema_1.*"]})
        assert ensure_valid_schema(s) == []
        entities = EntityGenerator(s).inspect_entities()
        assert entities["procedure_refs"] == {"database_1.schema_1.*"}
        assert "database_1.schema_1" in entities["schema_refs"]

    def test_bad_access_level_is_rejected(self):
        assert ensure_valid_schema(spec({"admin": ["database_1.schema_1.*"]})) != []

    def test_write_is_rejected(self):
        generator = EntityGenerator(spec({"write": ["database_1.schema_1.*"]}))
        with pytest.raises(Exception, match="procedures.write"):
            generator.inspect_entities()

    @pytest.mark.parametrize(
        "name",
        [
            "database_1.schema_1.my_proc",
            'database_1.schema_1."my_proc(number)"',
            "database_1.*.*",
            "database_1.sch_*.*",
            "database_1.schema_1",
            "*.schema_1.*",
        ],
    )
    def test_bad_names_are_rejected(self, name):
        generator = EntityGenerator(spec({"read": [name]}))
        with pytest.raises(Exception, match="procedure name"):
            generator.inspect_entities()

    def test_database_must_be_readable(self):
        s = spec({"read": ["database_2.schema_1.*"]})
        with pytest.raises(Exception, match="procedure read privileges"):
            EntityGenerator(s).inspect_entities()

    def test_missing_schema_fails_the_entity_check(self, mocker):
        from permifrost.snowflake_spec_loader import SnowflakeSpecLoader

        loader = SnowflakeSpecLoader.__new__(SnowflakeSpecLoader)
        loader.entities = EntityGenerator(
            spec({"read": ["database_1.nope.*"]})
        ).inspect_entities()
        conn = mocker.MagicMock()
        conn.show_schemas.return_value = ["database_1.schema_1"]
        errors = loader.check_schema_ref_entities(conn)
        assert len(errors) == 1 and "database_1.nope" in errors[0]


class TestProcedureConnector:
    @pytest.fixture
    def conn(self, mocker, monkeypatch):
        for key in ("USER", "PASSWORD", "ACCOUNT", "DATABASE", "ROLE", "WAREHOUSE"):
            monkeypatch.setenv(f"PERMISSION_BOT_{key}", "TEST")
        mocker.patch("sqlalchemy.create_engine")
        conn = SnowflakeConnector()
        conn.run_query = mocker.MagicMock()
        return conn

    @pytest.mark.parametrize(
        "name, expected",
        [
            ('DB.SCH."MY_PROC(NUMBER, VARCHAR)"', "db.sch.*"),
            ('DB.SCH."MY_PROC(NUMBER(38,0)):VARCHAR(16777216)"', "db.sch.*"),
            ("DB.SCH.MY_PROC(NUMBER, VARCHAR):VARCHAR", "db.sch.*"),
            ('DB.SCH."MY.PROC(VARCHAR)"', "db.sch.*"),
            ('DB.SCH."MY_PROC()"', "db.sch.*"),
            ('"Db"."My Schema"."P(NUMBER)"', '"Db"."My Schema".*'),
            ("DB.SCH.<PROCEDURE>", "db.sch.<procedure>"),
        ],
    )
    def test_procedure_grant_name(self, name, expected):
        assert SnowflakeConnector.procedure_grant_name(name) == expected

    def test_grants_to_role_reduces_procedures_to_schemas(self, conn, mocker):
        mocker.patch.object(
            conn.run_query(),
            "fetchall",
            return_value=[
                {
                    "privilege": "USAGE",
                    "granted_on": "PROCEDURE",
                    "name": 'DB.SCH."A(NUMBER)"',
                },
                {
                    "privilege": "USAGE",
                    "granted_on": "PROCEDURE",
                    "name": 'DB.SCH."B()"',
                },
                {
                    "privilege": "OWNERSHIP",
                    "granted_on": "PROCEDURE",
                    "name": 'DB.SCH."C()"',
                },
                {"privilege": "USAGE", "granted_on": "SCHEMA", "name": "DB.SCH"},
            ],
        )
        assert conn.show_grants_to_role("some_role") == {
            "usage": {
                "procedure": ["db.sch.*", "db.sch.*"],
                "schema": ["db.sch"],
            },
            "ownership": {"procedure": ["db.sch.*"]},
        }

    @pytest.mark.parametrize("grant_on", ["PROCEDURE", "FUNCTION"])
    def test_future_grants_are_normalized(self, conn, mocker, grant_on):
        mocker.patch.object(
            conn.run_query(),
            "fetchall",
            return_value=[
                {
                    "grant_to": "ROLE",
                    "grantee_name": "SOME_ROLE",
                    "privilege": "USAGE",
                    "grant_on": grant_on,
                    "name": "DATABASE_1.SCHEMA_1.<PROCEDURE>",
                }
            ],
        )
        assert conn.show_future_grants(schema="database_1.schema_1") == {
            "some_role": {"usage": {"procedure": ["database_1.schema_1.<procedure>"]}}
        }
