"""Static checks on the deployment wiring.

Docker is not available in CI or in this checkout, so `docker compose config`
never runs and a malformed compose file would only surface at deploy time.
These read the files instead and assert the invariants that matter: the
migration ordering, that nothing runs alembic on the app lifecycle path, that
the volumes the app writes to are pre-created in the image (or they come up
root-owned and the container dies at import), and that every interpolated
variable is actually declared.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "docker-compose.yml"
ENV_EXAMPLE_PATH = ROOT / ".env.example"
DOCKERFILE_PATH = ROOT / "Dockerfile"
ENTRYPOINT_PATH = ROOT / "docker-entrypoint.sh"
FRONTEND_ROOT = ROOT.parent / "techpulse_frontend"


@pytest.fixture(scope="module")
def raw_compose() -> str:
    return COMPOSE_PATH.read_text()


@pytest.fixture(scope="module")
def compose(raw_compose: str) -> dict:
    return yaml.safe_load(raw_compose)


@pytest.fixture(scope="module")
def services(compose: dict) -> dict:
    return compose.get("services", {})


@pytest.fixture(scope="module")
def declared_env_vars() -> set[str]:
    """Variable names declared in the single root .env.example."""
    names = set()
    for line in ENV_EXAMPLE_PATH.read_text().splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            names.add(stripped.partition("=")[0].strip())
    return names


class TestMigrationLifecycle:
    def test_migrate_is_its_own_service(self, services: dict) -> None:
        assert "migrate" in services, "no separate migration step exists"
        entrypoint = str(services["migrate"].get("entrypoint", ""))
        assert "alembic" in entrypoint
        assert "upgrade" in entrypoint

    def test_migrate_is_not_long_running(self, services: dict) -> None:
        """It exits when done; a restart policy would bring it back."""
        assert services["migrate"].get("restart") in ("no", '"no"')

    def test_api_waits_for_migrations_to_complete(self, services: dict) -> None:
        deps = services["api"].get("depends_on") or {}
        assert deps.get("migrate") == {"condition": "service_completed_successfully"}, (
            "api must not start before migrations finish successfully"
        )

    def test_migrate_waits_for_the_database(self, services: dict) -> None:
        deps = services["migrate"].get("depends_on") or {}
        assert deps.get("db", {}).get("condition") == "service_healthy"

    def test_nothing_waits_on_a_service_that_restarts(self, services: dict) -> None:
        for name, svc in services.items():
            for dep, cond in (svc.get("depends_on") or {}).items():
                if cond != "service_completed_successfully":
                    continue
                target = services.get(dep, {})
                assert target.get("restart") in ("no", '"no"'), (
                    f"{name} waits for {dep} to exit, but its restart policy is "
                    f"{target.get('restart')!r}"
                )

    def test_app_startup_does_not_run_alembic(self) -> None:
        """docker-entrypoint.sh starts the web server and nothing else."""
        executing = [
            line.strip()
            for line in ENTRYPOINT_PATH.read_text().splitlines()
            if line.strip() and not line.strip().startswith("#") and "alembic" in line
        ]
        assert not executing, "docker-entrypoint.sh invokes alembic: " + "; ".join(
            executing
        )

    def test_no_startup_run_migrations_switch_remains(self) -> None:
        """The dead config field and its template entry both go.

        Matched as a field declaration, not a bare substring: the comment
        explaining why it was removed still names it.
        """
        config_source = (ROOT / "app/core/config.py").read_text()
        assert not re.search(
            r"^\s*STARTUP_RUN_MIGRATIONS\s*:", config_source, re.MULTILINE
        ), "STARTUP_RUN_MIGRATIONS is still declared as a settings field"
        assert "STARTUP_RUN_MIGRATIONS" not in ENV_EXAMPLE_PATH.read_text()


class TestWritableVolumes:
    def test_the_image_pre_creates_every_mounted_app_path(
        self, raw_compose: str
    ) -> None:
        """A named volume inherits ownership from the image path.

        Docker seeds a fresh named volume from whatever the image has at that
        path. If the path does not exist, the volume is created empty and
        root-owned, and a non-root process cannot write to it -- which for this
        image means dying in logging_setup.py at import, before uvicorn starts.
        """
        dockerfile = DOCKERFILE_PATH.read_text()
        mounts = re.findall(
            r"^\s*-\s*(\w+):(/app/[\w/]+)\s*$", raw_compose, re.MULTILINE
        )
        assert mounts, "no /app volumes found; the parsing may have drifted"
        for volume, path in mounts:
            assert path in dockerfile, (
                f"volume {volume} mounts {path}, which the Dockerfile never "
                f"creates -- it would come up root-owned"
            )

    def test_the_app_runs_as_a_non_root_user(self) -> None:
        dockerfile = DOCKERFILE_PATH.read_text()
        assert "USER appuser" in dockerfile

    def test_artifacts_live_in_object_storage_not_on_a_volume(
        self, compose: dict
    ) -> None:
        """The generation-1 filesystem storage was removed; artifacts live in
        the S3-compatible store.

        Two drifts would be silent if left unasserted: an ``api_storage``
        volume creeping back onto the API service (the container would accept
        writes nobody reads), and the API losing its endpoint override (it
        would dial ``localhost:9000`` from inside the compose network, where
        nothing listens).
        """
        api = compose["services"]["api"]
        mounts = [
            mount
            for mount in api.get("volumes", [])
            if isinstance(mount, str) and "storage" in mount
        ]
        assert not mounts, f"the API still carries a storage volume: {mounts}"

        environment = api.get("environment", {})
        assert environment.get("S3_ENDPOINT_URL") == "http://rustfs:9000", (
            "the API must reach the object store on the compose network"
        )

    def test_the_storage_adapter_is_configured_from_settings(self) -> None:
        """The composition root builds the S3 adapter from settings; the
        setting names in compose, config and the container cannot drift apart
        silently."""
        config = (ROOT / "app" / "core" / "config.py").read_text()
        container = (ROOT / "app" / "modules" / "shared" / "container.py").read_text()

        assert re.search(r"^\s*S3_ENDPOINT_URL\s*:", config, re.MULTILINE), (
            "S3_ENDPOINT_URL is no longer declared in settings"
        )
        assert "S3StorageConfig.from_settings(settings)" in container, (
            "the storage adapter is no longer built from settings"
        )

    def test_the_object_store_is_a_named_volume(self, compose: dict) -> None:
        """A bind mount would put artifact data on the host filesystem, whose
        ownership and lifetime are the deployer's problem rather than Docker's."""
        assert "rustfs_data" in compose.get("volumes", {}), (
            "rustfs_data is not declared as a named volume"
        )
        for mount in compose["services"]["rustfs"].get("volumes", []):
            if isinstance(mount, str) and mount.startswith("rustfs_data:"):
                source = mount.split(":")[0]
                assert not source.startswith((".", "/", "~")), (
                    f"artifact storage is bind-mounted from {source!r} "
                    "instead of a named volume"
                )


class TestSingleRootEnvFile:
    def test_every_interpolated_variable_is_declared(
        self, raw_compose: str, declared_env_vars: set[str]
    ) -> None:
        """Compose interpolates the whole file, active services or not."""
        missing = []
        for match in re.finditer(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-?]?)([^}]*)\}", raw_compose
        ):
            var, modifier = match.group(1), match.group(2)
            if modifier:  # ${VAR:-default} or ${VAR:?message}
                continue
            if var not in declared_env_vars:
                missing.append(var)
        assert not missing, (
            "interpolated but not declared in .env.example: "
            + ", ".join(sorted(set(missing)))
        )

    def test_variables_marked_required_are_declared(
        self, raw_compose: str, declared_env_vars: set[str]
    ) -> None:
        required = {
            m.group(1)
            for m in re.finditer(r"\$\{([A-Za-z_][A-Za-z0-9_]*):[?-]", raw_compose)
        }
        assert required, "expected at least one ${VAR:?...} guard"
        assert required <= declared_env_vars, "required but undeclared: " + ", ".join(
            sorted(required - declared_env_vars)
        )

    def test_the_app_service_receives_the_root_env_file(self, services: dict) -> None:
        for name in ("api", "migrate"):
            assert ".env" in (services[name].get("env_file") or []), (
                f"{name} does not receive the root .env"
            )

    def test_the_database_does_not_receive_application_secrets(
        self, services: dict
    ) -> None:
        """postgres is configured by explicit keys, not the whole file."""
        env_file = services["db"].get("env_file")
        assert env_file is None, "db should list only the variables it needs"
        keys = set(services["db"].get("environment", {}))
        assert keys == {"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"}


class TestDevOnlyServices:
    @pytest.mark.parametrize("name", ["mailhog"])
    def test_local_dev_services_are_profile_gated(
        self, services: dict, name: str
    ) -> None:
        assert "dev" in (services.get(name, {}).get("profiles") or []), (
            f"{name} is local-dev only and must not start under `docker compose up`"
        )

    def test_the_object_store_is_not_dev_gated(self, services: dict) -> None:
        """rustfs is where every artifact lives: it is a core service, and
        `docker compose up` must bring it up or the API has nowhere to store."""
        rustfs = services.get("rustfs", {})
        assert rustfs, "the rustfs service is gone; artifacts have no home"
        assert "dev" not in (rustfs.get("profiles") or []), (
            "rustfs must start under `docker compose up`, not only under the dev profile"
        )

    def test_no_literal_credentials_anywhere_in_compose(self, raw_compose: str) -> None:
        assert "MwakiPeter" not in raw_compose


class TestSharedImage:
    def test_api_and_migrate_are_built_once(self, services: dict) -> None:
        images = {services[n].get("image") for n in ("api", "migrate")}
        assert len(images) == 1 and None not in images

    def test_both_services_carry_the_build_definition(self, services: dict) -> None:
        """The `<<: *backend-image` merge must actually land."""
        for name in ("api", "migrate"):
            assert "build" in services[name], f"{name} lost the shared build anchor"


class TestFrontendEntryPoint:
    def test_frontend_is_built_from_the_sibling_repository(self, services: dict) -> None:
        frontend = services.get("frontend")
        assert frontend, "the nginx frontend service is missing"
        build = frontend.get("build") or {}
        assert build.get("context") == "../techpulse_frontend"
        assert build.get("dockerfile") == "Dockerfile"

    def test_frontend_is_published_on_its_own_port(self, services: dict) -> None:
        ports = services["frontend"].get("ports") or []
        assert len(ports) == 1
        assert "8080" in str(ports[0])

    def test_api_trusts_forwarded_headers_only_from_the_frontend_address(
        self, compose: dict, services: dict
    ) -> None:
        frontend = services["frontend"]
        address = frontend["networks"]["default"]["ipv4_address"]
        assert address == "172.30.0.10"
        subnet = compose["networks"]["default"]["ipam"]["config"][0]["subnet"]
        assert address.rsplit(".", 1)[0] in subnet

        environment = services["api"]["environment"]
        assert environment["TRUST_PROXY_HEADERS"] == "true"
        assert environment["FORWARDED_ALLOW_IPS"] == address

    def test_frontend_waits_for_a_healthy_api(self, services: dict) -> None:
        deps = services["frontend"].get("depends_on") or {}
        assert deps.get("api") == {"condition": "service_healthy"}


class TestServiceReadiness:
    def test_workers_wait_for_schema_and_dependencies(self, services: dict) -> None:
        for name in ("email-worker", "scanning-transfer-worker", "scanning-control-worker"):
            deps = services[name].get("depends_on") or {}
            assert deps.get("db", {}).get("condition") == "service_healthy", name
            assert deps.get("migrate", {}).get("condition") == "service_completed_successfully", name
            assert deps.get("redis", {}).get("condition") == "service_healthy", name

    def test_scanning_workers_wait_for_object_storage(self, services: dict) -> None:
        for name in ("scanning-transfer-worker", "scanning-control-worker"):
            deps = services[name].get("depends_on") or {}
            assert deps.get("rustfs", {}).get("condition") == "service_healthy", name

    def test_api_waits_for_object_storage_to_be_healthy(self, services: dict) -> None:
        deps = services["api"].get("depends_on") or {}
        assert deps.get("rustfs", {}).get("condition") == "service_healthy"

    def test_long_running_services_have_healthchecks(self, services: dict) -> None:
        for name in (
            "db",
            "redis",
            "rustfs",
            "api",
            "email-worker",
            "scanning-transfer-worker",
            "scanning-control-worker",
        ):
            healthcheck = services[name].get("healthcheck") or {}
            if name == "api":
                # Provided by the image Dockerfile.
                assert "HEALTHCHECK" in DOCKERFILE_PATH.read_text()
                continue
            assert healthcheck.get("disable") is not True, name
            assert healthcheck.get("test"), name

    def test_frontend_image_provides_a_healthcheck(self) -> None:
        """The frontend service healthcheck comes from its image Dockerfile.

        The frontend lives in a sibling repository that the backend CI checkout
        does not contain, so only this assertion is skipped when that directory
        is absent. If the directory is present but its Dockerfile is missing,
        that is a real wiring gap and must fail.
        """
        if not FRONTEND_ROOT.is_dir():
            pytest.skip(
                "sibling techpulse_frontend directory is absent; "
                "cannot verify its Dockerfile defines HEALTHCHECK"
            )
        frontend_dockerfile = FRONTEND_ROOT / "Dockerfile"
        assert frontend_dockerfile.is_file(), (
            f"{frontend_dockerfile} is missing; the frontend image "
            "healthcheck cannot be verified"
        )
        assert "HEALTHCHECK" in frontend_dockerfile.read_text()

    def test_production_services_never_inherit_worker_pool_all(self, services: dict) -> None:
        for name, svc in services.items():
            if name in {"frontend", "db", "redis", "rustfs", "mailhog"}:
                continue
            if not (svc.get("build") or svc.get("image", "").startswith("techpulse-backend")):
                continue
            environment = svc.get("environment") or {}
            assert environment.get("WORKER_POOL") in {"transfer", "control"}, name


class TestPortExposure:
    def test_only_the_frontend_is_published_in_production(self, services: dict) -> None:
        published = {
            name: svc["ports"]
            for name, svc in services.items()
            if svc.get("ports")
        }
        assert set(published) == {"frontend"}, (
            "production must expose only the nginx entry point, but these "
            f"services publish host ports: {sorted(published)}"
        )

    def test_dev_override_publishes_the_local_ports(self) -> None:
        dev_path = ROOT / "docker-compose.dev.yml"
        assert dev_path.exists(), "the local-development override is missing"
        dev_compose = yaml.safe_load(dev_path.read_text())
        dev_services = dev_compose.get("services", {})
        assert set(dev_services) == {"db", "api", "redis", "rustfs", "mailhog"}
        assert all(svc.get("ports") for svc in dev_services.values())
