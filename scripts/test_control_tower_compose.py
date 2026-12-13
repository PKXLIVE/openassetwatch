from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
BACKEND_DOCKERFILE = REPO_ROOT / "backend" / "Dockerfile"
DOC_FILES = [
    REPO_ROOT / "README.md",
    REPO_ROOT / "backend" / "README.md",
    REPO_ROOT / "web" / "README.md",
    REPO_ROOT / "docs" / "CONTROL_TOWER_DEPLOYMENT.md",
]


class ControlTowerComposeReadinessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.compose_text = COMPOSE_FILE.read_text(encoding="utf-8")

    def test_postgres_backend_and_web_healthchecks_exist(self) -> None:
        self.assertIn("pg_isready -U openassetwatch -d openassetwatch", self.compose_text)
        self.assertIn("urllib.request.urlopen('http://127.0.0.1:8000/ready'", self.compose_text)
        self.assertIn("wget -q -O /dev/null http://127.0.0.1/", self.compose_text)
        self.assertNotIn("docker-entrypoint-initdb.d/schema.sql", self.compose_text)
        self.assertIn("./backend:/app:ro", self.compose_text)

    def test_health_aware_dependency_ordering(self) -> None:
        self.assertRegex(
            self.compose_text,
            r"(?s)backend:\s+build:.*?depends_on:\s+postgres:\s+condition: service_healthy",
        )
        self.assertRegex(
            self.compose_text,
            r"(?s)web:\s+image: nginx:1\.27-alpine.*?depends_on:\s+backend:\s+condition: service_healthy",
        )

    def test_backend_dependencies_install_at_image_build_time(self) -> None:
        dockerfile = BACKEND_DOCKERFILE.read_text(encoding="utf-8")

        self.assertIn("context: ./backend", self.compose_text)
        self.assertIn("openassetwatch-control-tower-backend:local", self.compose_text)
        self.assertNotRegex(self.compose_text, r"(?i)pip\s+install")
        self.assertIn(
            "RUN pip install --no-cache-dir --require-hashes -r /tmp/openassetwatch-requirements.txt",
            dockerfile,
        )
        self.assertIn("COPY app ./app", dockerfile)

    def test_host_ports_are_localhost_only(self) -> None:
        self.assertIn('"127.0.0.1:5432:5432"', self.compose_text)
        self.assertIn('"127.0.0.1:8000:8000"', self.compose_text)
        self.assertIn('"127.0.0.1:8080:80"', self.compose_text)
        self.assertNotRegex(self.compose_text, r'(?m)^\s+-\s+"?(?:0\.0\.0\.0:)?(?:5432|6379|8000|8080):')

    def test_redis_is_not_retained_without_mvp_usage(self) -> None:
        self.assertNotRegex(self.compose_text, r"(?m)^\s{2}redis:")
        self.assertNotIn("openassetwatch-redis", self.compose_text)
        requirements = (REPO_ROOT / "backend" / "requirements.txt").read_text(encoding="utf-8")
        self.assertNotRegex(requirements, r"(?m)^redis\b")

    def test_demo_seed_service_uses_backend_image_and_profile(self) -> None:
        self.assertRegex(
            self.compose_text,
            r"(?s)demo-seed:\s+profiles: \[\"demo\"\].*?image: openassetwatch-control-tower-backend:local",
        )
        self.assertIn("OPENASSETWATCH_DEMO_SEED_ALLOW_COMPOSE_HOST: \"1\"", self.compose_text)
        self.assertIn("scripts/seed_control_tower_demo.py", self.compose_text)
        self.assertIn("--allow-compose-database-host", self.compose_text)
        self.assertRegex(
            self.compose_text,
            r"(?s)demo-seed:.*?depends_on:\s+postgres:\s+condition: service_healthy",
        )

    def test_docs_match_compose_readiness(self) -> None:
        for path in DOC_FILES:
            with self.subTest(path=path):
                content = path.read_text(encoding="utf-8")
                self.assertIn("localhost", content)
        deployment_doc = (REPO_ROOT / "docs" / "CONTROL_TOWER_DEPLOYMENT.md").read_text(encoding="utf-8")
        self.assertIn("Redis is not part of the current Control Tower MVP stack", deployment_doc)

    def test_no_legacy_branding_or_disallowed_images(self) -> None:
        checked_paths = [
            COMPOSE_FILE, *DOC_FILES, REPO_ROOT / "backend" / "Dockerfile",
            REPO_ROOT / "docker-compose.control-tower.yml", REPO_ROOT / "frontend" / "Dockerfile",
            REPO_ROOT / "docker" / "control-tower" / "edge.conf", REPO_ROOT / "docker" / "control-tower" / "lab_tls.sh",
            REPO_ROOT / "docker" / "control-tower" / "lab_secrets.sh",
            REPO_ROOT / "docker" / "control-tower" / "backend_serve.py", REPO_ROOT / "scripts" / "control_tower_stage.py",
            REPO_ROOT / ".env.example",
        ]
        disallowed_markers = (
            "".join(chr(value) for value in (65, 105, 83, 79, 67)),
            "".join(chr(value) for value in (98, 101, 101, 110, 117, 97, 114)),
            "".join(chr(value) for value in (116, 114, 121, 97, 105, 115, 111, 99)),
            "".join(
                chr(value)
                for value in (
                    103,
                    104,
                    99,
                    114,
                    46,
                    105,
                    111,
                    47,
                    98,
                    101,
                    101,
                    110,
                    117,
                    97,
                    114,
                )
            ),
        )
        for path in checked_paths:
            with self.subTest(path=path):
                content = path.read_text(encoding="utf-8")
                for marker in disallowed_markers:
                    self.assertNotIn(marker, content)


PRODUCTION_COMPOSE_FILE = REPO_ROOT / "docker-compose.control-tower.yml"
FRONTEND_DOCKERFILE = REPO_ROOT / "frontend" / "Dockerfile"
BACKEND_LAUNCHER = REPO_ROOT / "docker" / "control-tower" / "backend_serve.py"
EDGE_CONFIG = REPO_ROOT / "docker" / "control-tower" / "edge.conf"
LAB_TLS_SCRIPT = REPO_ROOT / "docker" / "control-tower" / "lab_tls.sh"
LAB_SECRETS_SCRIPT = REPO_ROOT / "docker" / "control-tower" / "lab_secrets.sh"
DEPLOYMENT_DOC = REPO_ROOT / "docs" / "CONTROL_TOWER_DEPLOYMENT.md"
POSTGRES_IMAGE = "postgres:16@sha256:4b7183ac05f8ef417db21fd72d71047a4238340c261d3cc3ddb6d579ab5071ae"
STAGE_SCRIPT = REPO_ROOT / "scripts" / "control_tower_stage.py"
ACCEPTED_BACKEND = "8000967897bced2b456e776027537cee4a3b764d"
ACCEPTED_FRONTEND = "ffd5344982457d1d85337f5c213dd41443c22e95"
ACCEPTED_FRONTEND_SUBTREE = "a6e51446e037cdb68da0320e363847f2b6642722"


def _service_block(compose_text: str, name: str) -> str:
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|^[a-z]|\Z)", compose_text)
    if match is None:
        raise AssertionError(f"service {name} is not defined")
    return match.group(1)


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _edge_servers() -> dict[str, str]:
    """Map each edge listen port to its server block, comments removed."""

    config = "\n".join(line.split("#", 1)[0] for line in EDGE_CONFIG.read_text(encoding="utf-8").splitlines())
    servers: dict[str, str] = {}
    for start in [m.start() for m in re.finditer(r"(?m)^server \{", config)]:
        depth, index = 0, config.index("{", start)
        for index in range(index, len(config)):
            depth += {"{": 1, "}": -1}.get(config[index], 0)
            if depth == 0:
                break
        block = config[start:index + 1]
        port = re.search(r"listen (\d+) ssl;", block)
        if port is None:
            raise AssertionError("every edge server must listen with TLS")
        servers[port.group(1)] = block
    return servers


def _agent_ingress_bodies(block: str) -> dict[str, str]:
    return {path: body for modifier, path, body in
            re.findall(r"location\s+(=\s+)?(\S+)\s*\{((?:[^{}]|\{[^{}]*\})*)\}", block) if modifier}


def _agent_ingress_routes(block: str) -> dict[str, set[str]]:
    """Exact-match routes the ingress forwards and the methods each allows.

    Any location other than exact matches and the catch-all refusal fails the
    test, so a prefix or regular-expression route cannot widen the allowlist.
    """

    routes: dict[str, set[str]] = {}
    for modifier, path, body in re.findall(r"location\s+(=\s+)?(\S+)\s*\{((?:[^{}]|\{[^{}]*\})*)\}", block):
        if not modifier:
            if path != "/" or not re.fullmatch(r"\s*return 404;\s*", body):
                raise AssertionError(f"non-exact ingress location {path}")
            continue
        allowed = re.search(r"limit_except\s+([A-Z ]+?)\s*\{\s*deny all;\s*\}", body)
        if allowed is None or "proxy_pass" not in body:
            raise AssertionError(f"ingress route {path} must limit methods and proxy upstream")
        routes[path] = set(allowed.group(1).split())
    if len(re.findall(r"\blocation\b", block)) != len(routes) + 1:
        raise AssertionError("ingress locations could not all be classified")
    return routes


class ControlTowerProductionComposeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = PRODUCTION_COMPOSE_FILE.read_text(encoding="utf-8")

    def test_single_entry_point_defines_the_complete_production_pair(self) -> None:
        self.assertRegex(self.text, r"(?m)^name: oaw-local-operator$")
        for service in ("postgres", "backend-migrate", "backend", "frontend", "edge"):
            with self.subTest(service=service):
                _service_block(self.text, service)
        self.assertNotRegex(self.text, r"(?m)^  web:")
        self.assertNotIn("container_name:", self.text)

    def test_only_loopback_ports_are_published_and_database_is_private(self) -> None:
        published = re.findall(r'(?m)^\s+-\s+"([^"]+)"\s*$', "\n".join(
            block for block in (_service_block(self.text, s) for s in ("postgres", "backend", "frontend", "edge"))
        ))
        mappings = [item for item in published if re.search(r":\d+$", item)]
        self.assertEqual(
            sorted(mappings),
            sorted(["127.0.0.1:${OAW_EDGE_PORT:-8443}:8443", "127.0.0.1:${OAW_AGENT_PORT:-18443}:9443"]),
        )
        self.assertNotIn("ports:", _service_block(self.text, "postgres"))
        self.assertNotIn("ports:", _service_block(self.text, "frontend"))
        # The full API stays private: agents reach it only through the edge allowlist.
        self.assertNotIn("ports:", _service_block(self.text, "backend"))
        self.assertNotIn("expose:", _service_block(self.text, "backend"))

    def test_startup_waits_for_database_migrations_backend_and_nextjs(self) -> None:
        self.assertRegex(_service_block(self.text, "backend-migrate"),
                         r"(?s)depends_on:\s+postgres:\s+condition: service_healthy")
        self.assertRegex(_service_block(self.text, "backend"),
                         r"(?s)depends_on:\s+backend-migrate:\s+condition: service_completed_successfully")
        self.assertRegex(_service_block(self.text, "frontend"),
                         r"(?s)depends_on:\s+backend:\s+condition: service_healthy")
        self.assertRegex(_service_block(self.text, "edge"),
                         r"(?s)depends_on:\s+frontend:\s+condition: service_healthy")
        self.assertIn("pg_isready -U openassetwatch -d openassetwatch", _service_block(self.text, "postgres"))
        backend = _service_block(self.text, "backend")
        self.assertIn("https://backend:8443/ready", backend)
        self.assertIn("cafile='/etc/openassetwatch/tls/lab-ca.crt'", backend)
        self.assertNotRegex(backend, r"http://[^\s'\"]*:8000")
        self.assertIn("http://127.0.0.1:3000/api/ready", _service_block(self.text, "frontend"))
        self.assertIn('"migrate"', _service_block(self.text, "backend-migrate"))
        self.assertIn('restart: "no"', _service_block(self.text, "backend-migrate"))

    def test_production_runtime_has_no_reload_or_source_bind_mounts(self) -> None:
        self.assertNotIn("--reload", self.text)
        self.assertNotRegex(self.text, r"(?m)^\s+-\s+\./(?:backend|frontend|web)")
        self.assertNotIn("/app:ro", self.text)
        self.assertNotIn("backend/app/static", self.text)
        for service in ("backend-migrate", "backend"):
            block = _service_block(self.text, service)
            self.assertIn("target: production", block)
            self.assertIn("${OAW_BACKEND_CONTEXT:?", block)
        self.assertIn("${OAW_FRONTEND_CONTEXT:?", _service_block(self.text, "frontend"))

    def test_secrets_come_from_files_and_are_never_defaulted(self) -> None:
        for name in ("postgres_password", "backend_database_password", "admin_token", "collector_token",
                     "backend_tls_key", "edge_tls_key"):
            with self.subTest(secret=name):
                self.assertRegex(self.text, rf"(?m)^  {name}:\n    file: \$\{{OAW_SECRETS_DIR:\?[^}}]+\}}/{name}$")
        self.assertIn("POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password", self.text)
        self.assertNotRegex(self.text, r"(?m)POSTGRES_PASSWORD:")
        self.assertNotRegex(self.text, r"(?i)(PASSWORD|TOKEN|API_KEY)\s*:\s*\$\{[^}]*:-")
        self.assertNotIn("change_me", self.text)
        self.assertNotIn("DATABASE_URL", self.text)

    def test_each_secret_file_has_exactly_one_consuming_identity(self) -> None:
        # File secrets are bind-mounted with host ownership, so each consuming
        # user needs its own file: PostgreSQL (UID 999) and the backend (10001).
        postgres = _service_block(self.text, "postgres")
        self.assertRegex(postgres, r"(?m)^    secrets:\n      - postgres_password\n(?!      -)")
        for service in ("backend-migrate", "backend"):
            with self.subTest(service=service):
                block = _service_block(self.text, service)
                self.assertRegex(block, r"(?m)^      - source: backend_database_password\n        target: postgres_password$")
                self.assertNotRegex(block, r"(?m)^      - postgres_password$")
                self.assertRegex(block, r"(?m)^      - admin_token$")
                self.assertRegex(block, r"(?m)^      - collector_token$")

    def test_tls_routing_uses_fixed_backend_origin_and_exact_browser_origin(self) -> None:
        frontend = _service_block(self.text, "frontend")
        self.assertIn("OAW_API_ORIGIN: https://backend:8443", frontend)
        self.assertIn("NODE_EXTRA_CA_CERTS: /etc/openassetwatch/tls/lab-ca.crt", frontend)
        self.assertNotIn("NODE_TLS_REJECT_UNAUTHORIZED", self.text)
        backend = _service_block(self.text, "backend")
        self.assertIn("OPENASSETWATCH_TRUSTED_ORIGINS: https://localhost:${OAW_EDGE_PORT:-8443}", backend)
        self.assertNotIn("OPENASSETWATCH_CORS_ORIGINS", backend)
        edge = _service_block(self.text, "edge")
        self.assertIn("./docker/control-tower/edge.conf:/etc/nginx/conf.d/default.conf:ro", edge)
        # The agent ingress verifies the backend certificate against the lab CA.
        self.assertIn("${OAW_TLS_DIR:?}/lab-ca.crt:/etc/openassetwatch/tls/lab-ca.crt:ro", edge)
        self.assertIn("${OAW_TLS_DIR:?}/lab-ca.crt:/etc/openassetwatch/tls/lab-ca.crt:ro", backend)

    def test_database_volume_is_named_and_durable(self) -> None:
        self.assertIn("postgres_data:/var/lib/postgresql/data", _service_block(self.text, "postgres"))
        self.assertRegex(self.text, r"(?m)^volumes:\n  postgres_data:")

    def test_rendered_configuration_matches_the_static_contract(self) -> None:
        if shutil.which("docker") is None:
            self.skipTest("docker is not available")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("backend", "frontend", "secrets", "tls"):
                (root / name).mkdir()
            env = dict(os.environ, OAW_BACKEND_CONTEXT=str(root / "backend"),
                       OAW_FRONTEND_CONTEXT=str(root / "frontend"), OAW_SECRETS_DIR=str(root / "secrets"),
                       OAW_TLS_DIR=str(root / "tls"), OAW_BACKEND_COMMIT=ACCEPTED_BACKEND,
                       OAW_BACKEND_TREE="0" * 40, OAW_FRONTEND_COMMIT=ACCEPTED_FRONTEND,
                       OAW_FRONTEND_TREE=ACCEPTED_FRONTEND_SUBTREE, OAW_PACKAGING_COMMIT="0" * 40)
            result = subprocess.run(
                ["docker", "compose", "-f", str(PRODUCTION_COMPOSE_FILE), "--env-file", os.devnull,
                 "config", "--format", "json"],
                cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=60, check=False,
            )
        if result.returncode != 0 and "unknown flag" in result.stderr:
            self.skipTest("docker compose does not support JSON output")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        rendered = json.loads(result.stdout)
        services = rendered["services"]
        self.assertEqual(set(services), {"postgres", "backend-migrate", "backend", "frontend", "edge"})
        published = {
            (name, port.get("host_ip"), str(port.get("published")), int(port["target"]))
            for name, service in services.items() for port in service.get("ports", [])
        }
        self.assertEqual(published, {("edge", "127.0.0.1", "8443", 8443), ("edge", "127.0.0.1", "18443", 9443)})
        self.assertFalse(services["backend"].get("ports"))
        self.assertFalse(services["backend"].get("expose"))
        for name, service in services.items():
            for mount in service.get("volumes", []):
                with self.subTest(service=name, mount=mount.get("target")):
                    if mount["type"] == "bind":
                        self.assertTrue(mount.get("read_only"), mount)
                        self.assertNotIn(mount["target"], {"/app", "/usr/share/nginx/html"})
            command = " ".join(service.get("command") or [])
            self.assertNotIn("--reload", command)
        self.assertEqual(services["backend"]["build"]["target"], "production")
        for name in ("backend", "backend-migrate"):
            mounted = {(s["source"], s.get("target")) for s in services[name]["secrets"]}
            self.assertIn(("backend_database_password", "postgres_password"), mounted)
            self.assertNotIn(("postgres_password", None), mounted)
        self.assertEqual({s["source"] for s in services["postgres"]["secrets"]}, {"postgres_password"})
        self.assertEqual(services["frontend"]["build"]["args"]["OAW_SOURCE_COMMIT"], ACCEPTED_FRONTEND)
        self.assertEqual(services["backend"]["build"]["args"]["OAW_SOURCE_COMMIT"], ACCEPTED_BACKEND)


class ControlTowerProductionImageTests(unittest.TestCase):
    def test_backend_production_stage_is_packaged_without_reload(self) -> None:
        dockerfile = BACKEND_DOCKERFILE.read_text(encoding="utf-8")
        production = re.search(r"(?s)FROM base AS production\n(.*?)(?=\nFROM |\Z)", dockerfile)
        self.assertIsNotNone(production, "backend/Dockerfile needs a production stage")
        stage = production.group(1)
        self.assertIn("COPY database ./database", stage)
        self.assertIn("COPY packaging/backend_serve.py /opt/openassetwatch/backend_serve.py", stage)
        self.assertRegex(stage, r"(?m)^USER 10001$")
        self.assertEqual(re.findall(r"(?m)^EXPOSE (.+)$", stage), ["8443"])
        self.assertNotIn("--reload", stage)
        self.assertIn('LABEL org.opencontainers.image.revision="${OAW_SOURCE_COMMIT}"', stage)
        development = re.search(r"(?s)FROM base AS development\n(.*)$", dockerfile)
        self.assertIsNotNone(development, "the development stage must stay last for the existing compose file")
        self.assertIn("--reload", development.group(1))

    def test_frontend_image_builds_with_the_lockfile_and_runs_next_production_server(self) -> None:
        dockerfile = FRONTEND_DOCKERFILE.read_text(encoding="utf-8")
        self.assertRegex(dockerfile, r"(?m)^ARG NODE_IMAGE=node:24-bookworm-slim@sha256:[0-9a-f]{64}$")
        self.assertIn("pnpm install --frozen-lockfile --ignore-scripts", dockerfile)
        self.assertIn("pnpm build", dockerfile)
        self.assertIn('CMD ["node_modules/.bin/next", "start", "--hostname", "0.0.0.0", "--port", "3000"]', dockerfile)
        self.assertRegex(dockerfile, r"(?m)^USER node$")
        self.assertIn("NODE_ENV=production", dockerfile)
        self.assertNotIn("next dev", dockerfile)
        self.assertNotIn("NODE_TLS_REJECT_UNAUTHORIZED", dockerfile)
        self.assertIn('LABEL org.opencontainers.image.revision="${OAW_SOURCE_COMMIT}"', dockerfile)

    def test_edge_browser_server_terminates_tls_and_proxies_only_the_nextjs_service(self) -> None:
        servers = _edge_servers()
        browser = servers["8443"]
        self.assertIn("listen 8443 ssl;", browser)
        self.assertIn("ssl_protocols TLSv1.2 TLSv1.3;", browser)
        self.assertEqual(re.findall(r"proxy_pass\s+([^;]+);", browser), ["http://frontend:3000"])
        self.assertNotIn("backend", browser)
        self.assertIn("ssl_certificate_key /run/secrets/edge_tls_key;", browser)
        self.assertEqual(set(servers), {"8443", "9443"})
        for block in servers.values():
            self.assertNotRegex(block, r"(?m)^\s*(root|alias)\s")

    def test_edge_agent_ingress_is_an_exact_machine_route_allowlist_over_verified_tls(self) -> None:
        ingress = _edge_servers()["9443"]
        self.assertIn("listen 9443 ssl;", ingress)
        self.assertIn("ssl_certificate_key /run/secrets/edge_tls_key;", ingress)
        self.assertIn("ssl_protocols TLSv1.2 TLSv1.3;", ingress)
        self.assertEqual(_agent_ingress_routes(ingress), {
            "/api/v1/agents/enroll": {"POST"},
            "/api/v1/agents/check-in": {"POST"},
            "/api/v1/agents/inventory": {"POST"},
            "/api/v1/sensors/enroll": {"POST"},
            "/api/v1/sensors/check-in": {"POST"},
            "/api/v1/observations/batches": {"POST"},
            "/health": {"GET"},
        })
        # Upstream TLS is verified against the lab CA for the backend name.
        self.assertEqual(set(re.findall(r"proxy_pass\s+([^;]+);", ingress)), {"https://backend:8443"})
        self.assertIn("proxy_ssl_verify on;", ingress)
        self.assertIn("proxy_ssl_trusted_certificate /etc/openassetwatch/tls/lab-ca.crt;", ingress)
        self.assertIn("proxy_ssl_name backend;", ingress)
        self.assertNotIn("proxy_ssl_verify off", ingress)
        # Browser and administrator credentials never travel through the agent ingress.
        for header in ("Cookie", "X-OpenAssetWatch-Admin-Token", "X-OpenAssetWatch-CSRF", "Origin"):
            self.assertIn(f'proxy_set_header {header} "";', ingress)
        self.assertRegex(ingress, r"(?s)location / \{\s*return 404;\s*\}")

    def test_agent_ingress_requires_a_presented_credential_for_check_in_and_inventory(self) -> None:
        ingress = _edge_servers()["9443"]
        bodies = _agent_ingress_bodies(ingress)
        guard = r'if \(\$http_x_openassetwatch_agent_credential = ""\) \{\s*return 401;\s*\}'
        for path in ("/api/v1/agents/check-in", "/api/v1/agents/inventory"):
            with self.subTest(path=path):
                self.assertRegex(bodies[path], guard)
        # Enrollment presents a one-time token instead and is unchanged.
        self.assertNotIn("http_x_openassetwatch_agent_credential", bodies["/api/v1/agents/enroll"])
        self.assertNotIn("http_x_openassetwatch_agent_credential", bodies["/health"])
        # The presented credential reaches the backend, which validates it.
        self.assertNotRegex(ingress, r"(?i)proxy_set_header\s+X-OpenAssetWatch-Agent-Credential")

    def test_sensor_ingress_requires_a_bound_sensor_credential_for_check_in_and_batches(self) -> None:
        ingress = _edge_servers()["9443"]
        bodies = _agent_ingress_bodies(ingress)
        # Only enrolled, site-bound sensor credentials pass; the shared
        # development collector token the backend also accepts never does.
        guard = (r'if \(\$http_x_openassetwatch_collector_token !~ "\^oaw_sensor_v1\\\."\) '
                 r'\{\s*return 401;\s*\}')
        for path in ("/api/v1/sensors/check-in", "/api/v1/observations/batches"):
            with self.subTest(path=path):
                self.assertRegex(bodies[path], guard)
        # Enrollment presents its one-time token in the body instead.
        self.assertNotIn("http_x_openassetwatch_collector_token", bodies["/api/v1/sensors/enroll"])
        # The presented credential reaches the backend, which validates it.
        self.assertNotRegex(ingress, r"(?i)proxy_set_header\s+X-OpenAssetWatch-Collector-Token")
        # The server-wide body limit covers the largest sensor route (2 MiB).
        self.assertIn("client_max_body_size 4m;", ingress)

    def test_agent_ingress_refuses_operator_admin_site_write_and_unauthenticated_ingestion(self) -> None:
        routes = _agent_ingress_routes(_edge_servers()["9443"])
        refused = [
            ("POST", "/api/v1/sites"), ("GET", "/api/v1/sites"),
            ("POST", "/api/v1/admin/agent-enrollments"), ("GET", "/api/v1/admin/operators"),
            ("POST", "/api/v1/operator/session"), ("GET", "/api/v1/operator/session"),
            ("GET", "/api/v1/assets"), ("POST", "/api/v1/collections/local-inventory"),
            ("POST", "/api/v1/collectors/inventory"), ("GET", "/api/v1/observations/batches"),
            ("GET", "/api/v1/sensors"), ("POST", "/api/v1/sensors/enrollments"),
            ("POST", "/api/v1/admin/sensor-enrollments"), ("GET", "/api/v1/sensors/check-in"),
            ("POST", "/api/v1/sensors/enroll/"), ("POST", "/api/v1/observations/batches/x"),
            ("GET", "/docs"), ("GET", "/openapi.json"), ("GET", "/ready"), ("GET", "/"),
            ("GET", "/api/v1/agents/inventory"), ("POST", "/api/v1/agents/enroll/"),
            ("POST", "/api/v1/agents/inventory/../../sites"), ("POST", "/health"),
        ]
        for method, path in refused:
            with self.subTest(method=method, path=path):
                self.assertNotIn(method, routes.get(path, set()))

    def test_lab_tls_issues_name_constrained_certificates_with_matching_sans(self) -> None:
        script = LAB_TLS_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("nameConstraints=critical,permitted;DNS:localhost,permitted;DNS:backend", script)
        self.assertIn("subjectAltName=DNS:localhost,IP:127.0.0.1", script)
        self.assertIn("subjectAltName=DNS:backend", script)
        self.assertIn("extendedKeyUsage=serverAuth", script)
        self.assertIn("refusing to replace", script)
        self.assertIn('rm -f "$work/lab-ca.key"', script)
        # The backend runs as UID 10001 and must be able to read its own key.
        self.assertIn('chown 10001 "$out/backend_tls_key"', script)


class ControlTowerSecretProvisioningTests(unittest.TestCase):
    def test_script_assigns_each_secret_to_its_consumer_read_only(self) -> None:
        script = LAB_SECRETS_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("refusing to replace", script)
        self.assertIn("umask 077", script)
        self.assertRegex(script, r'chown "\$2" "\$out/\$1"')
        self.assertIn("write_secret postgres_password postgres:postgres", script)
        for name in ("backend_database_password", "admin_token", "collector_token"):
            self.assertRegex(script, rf"write_secret {name} 10001:10001 ")
        self.assertIn("chmod 0400", script)
        self.assertNotRegex(script, r"chmod\s+0?[0-7][0-7][1-7]\b")
        self.assertNotRegex(script, r"(?m)^\s*(echo|printf)[^>\n]*\$(value|password|token)")

    def test_documented_provisioning_uses_the_script_not_installer_owned_files(self) -> None:
        doc = DEPLOYMENT_DOC.read_text(encoding="utf-8")
        self.assertIn("sh /lab_secrets.sh /out", doc)
        self.assertNotIn("secrets.token_urlsafe", doc)
        self.assertIn("backend_database_password", doc)

    def test_provisioned_files_are_readable_only_by_their_consumers_under_linux_ownership(self) -> None:
        if shutil.which("docker") is None:
            self.skipTest("docker is not available")
        # A missing bind source would make Docker create a directory in its place.
        self.assertTrue(LAB_SECRETS_SCRIPT.is_file(), "docker/control-tower/lab_secrets.sh is missing")
        volume = f"oaw-secret-test-{os.getpid()}-{int(time.time())}"

        def run(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run(["docker", "run", "--rm", "--network", "none", *args],
                                  capture_output=True, text=True, timeout=120, check=False)

        subprocess.run(["docker", "volume", "create", volume], capture_output=True, check=True, timeout=60)
        try:
            provision = run("-v", f"{volume}:/out", "-v", f"{LAB_SECRETS_SCRIPT}:/lab_secrets.sh:ro",
                            POSTGRES_IMAGE, "sh", "/lab_secrets.sh", "/out")
            self.assertEqual(provision.returncode, 0, provision.stderr[-1000:])
            self.assertNotRegex(provision.stdout + provision.stderr, r"[A-Za-z0-9_-]{40,}")
            listing = run("-v", f"{volume}:/out:ro", "--entrypoint", "stat", POSTGRES_IMAGE, "-c", "%n %u %g %a",
                          "/out/postgres_password", "/out/backend_database_password", "/out/admin_token",
                          "/out/collector_token")
            self.assertEqual(listing.stdout.split("\n")[:4], [
                "/out/postgres_password 999 999 400", "/out/backend_database_password 10001 10001 400",
                "/out/admin_token 10001 10001 400", "/out/collector_token 10001 10001 400"])
            again = run("-v", f"{volume}:/out", "-v", f"{LAB_SECRETS_SCRIPT}:/lab_secrets.sh:ro",
                        POSTGRES_IMAGE, "sh", "/lab_secrets.sh", "/out")
            self.assertNotEqual(again.returncode, 0)
            reads = {
                ("postgres", "postgres_password"): 0, ("postgres", "admin_token"): 1,
                ("postgres", "backend_database_password"): 1, ("10001:10001", "backend_database_password"): 0,
                ("10001:10001", "admin_token"): 0, ("10001:10001", "collector_token"): 0,
                ("10001:10001", "postgres_password"): 1, ("65534:65534", "collector_token"): 1,
            }
            for (user, name), expected in reads.items():
                with self.subTest(user=user, secret=name):
                    result = run("-v", f"{volume}:/out:ro", "--user", user, "--entrypoint", "sh", POSTGRES_IMAGE,
                                 "-c", f"cat /out/{name} > /dev/null")
                    self.assertEqual(min(result.returncode, 1), expected, result.stderr[-300:])
            same = run("-v", f"{volume}:/out:ro", "--entrypoint", "sh", POSTGRES_IMAGE, "-c",
                       "cmp -s /out/postgres_password /out/backend_database_password")
            self.assertEqual(same.returncode, 0)
        finally:
            subprocess.run(["docker", "volume", "rm", volume], capture_output=True, timeout=60, check=False)


class ControlTowerBackendLauncherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.launcher = _load_module(BACKEND_LAUNCHER, "oaw_backend_serve_under_test")

    def _secrets(self, root: Path, **overrides: str) -> Path:
        values = {"postgres_password": "p" * 32, "admin_token": "a" * 40, "collector_token": "c" * 40}
        values.update(overrides)
        for name, value in values.items():
            (root / name).write_text(value + "\n", encoding="utf-8")
        return root

    def test_environment_is_built_from_secret_files_with_an_encoded_database_password(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self._secrets(Path(temporary), postgres_password="p@ss/word:" + "x" * 24)
            environment = {"OPENASSETWATCH_TRUSTED_ORIGINS": "https://localhost:8443"}
            self.launcher.configure_environment(environment, secrets_dir=root)
        self.assertEqual(
            environment["DATABASE_URL"],
            "postgresql+psycopg2://openassetwatch:p%40ss%2Fword%3A" + "x" * 24 + "@postgres:5432/openassetwatch",
        )
        self.assertEqual(environment["OPENASSETWATCH_ADMIN_TOKEN"], "a" * 40)
        self.assertEqual(environment["OPENASSETWATCH_COLLECTOR_TOKEN"], "c" * 40)

    def test_missing_short_or_shared_secrets_are_refused_without_echoing_values(self) -> None:
        cases = {
            "missing": None,
            "short": "short-value",
            "shared": "p" * 32,
        }
        for label, admin in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temporary:
                root = self._secrets(Path(temporary))
                if admin is None:
                    (root / "admin_token").unlink()
                else:
                    (root / "admin_token").write_text(admin, encoding="utf-8")
                with self.assertRaises(SystemExit) as raised:
                    self.launcher.configure_environment(
                        {"OPENASSETWATCH_TRUSTED_ORIGINS": "https://localhost:8443"}, secrets_dir=root)
                self.assertNotIn("p" * 32, str(raised.exception.code))
                self.assertIn("admin_token", str(raised.exception.code))

    def test_trusted_origins_must_be_exact_https_origins(self) -> None:
        for value in ("", "http://localhost:8443", "https://localhost:8443/", "https://*.example",
                      "https://localhost:8443,http://127.0.0.1:8080"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as temporary:
                root = self._secrets(Path(temporary))
                with self.assertRaises(SystemExit):
                    self.launcher.configure_environment({"OPENASSETWATCH_TRUSTED_ORIGINS": value},
                                                        secrets_dir=root)

    def test_serve_runs_one_tls_listener_and_no_plaintext_listener(self) -> None:
        import sys
        import types

        configs: list[dict] = []

        class Config:
            def __init__(self, app, **options):
                configs.append(options)

        class Server:
            def __init__(self, config):
                pass

            async def serve(self):
                return None

        fake_uvicorn = types.SimpleNamespace(Config=Config, Server=Server)
        fake_app = types.ModuleType("app.main")
        fake_app.app = object()
        fake_package = types.ModuleType("app")
        fake_package.main = fake_app
        saved = {name: sys.modules.get(name) for name in ("uvicorn", "app", "app.main")}
        sys.modules.update({"uvicorn": fake_uvicorn, "app": fake_package, "app.main": fake_app})
        try:
            import asyncio

            asyncio.run(self.launcher._serve())
        finally:
            for name, module in saved.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module
        self.assertEqual(len(configs), 1, "the packaged API must run exactly one listener")
        listener = configs[0]
        self.assertEqual(listener["port"], 8443)
        self.assertEqual(listener["ssl_certfile"], "/etc/openassetwatch/tls/backend.crt")
        self.assertEqual(listener["ssl_keyfile"], "/run/secrets/backend_tls_key")
        self.assertEqual(listener["lifespan"], "on")
        self.assertFalse(listener["proxy_headers"])
        source = BACKEND_LAUNCHER.read_text(encoding="utf-8")
        self.assertNotRegex(source, r"port\s*=\s*8000")

    def test_database_url_supplied_by_environment_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self._secrets(Path(temporary))
            with self.assertRaises(SystemExit):
                self.launcher.configure_environment(
                    {"OPENASSETWATCH_TRUSTED_ORIGINS": "https://localhost:8443", "DATABASE_URL": "x"},
                    secrets_dir=root)


class ControlTowerStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.stage = _load_module(STAGE_SCRIPT, "oaw_control_tower_stage_under_test")

    def test_rejects_abbreviated_or_unknown_revisions(self) -> None:
        for value in ("8000967", "HEAD", "z" * 40, "1" * 40):
            with self.subTest(value=value):
                with self.assertRaises(self.stage.StageError):
                    self.stage.resolve_commit(REPO_ROOT, value)

    def test_output_directory_must_be_new_and_outside_the_repository(self) -> None:
        with self.assertRaises(self.stage.StageError):
            self.stage.check_output_directory(REPO_ROOT, REPO_ROOT / "stage")
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "existing").mkdir()
            (Path(temporary) / "existing" / "file").write_text("x", encoding="utf-8")
            with self.assertRaises(self.stage.StageError):
                self.stage.check_output_directory(REPO_ROOT, Path(temporary) / "existing")

    def test_stages_accepted_revisions_with_provenance_and_nextjs_guard(self) -> None:
        try:
            self.stage.resolve_commit(REPO_ROOT, ACCEPTED_FRONTEND)
        except self.stage.StageError:
            self.skipTest("accepted frontend revision is not present in this clone")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "stage"
            record = self.stage.stage(REPO_ROOT, backend_commit=ACCEPTED_BACKEND,
                                      frontend_commit=ACCEPTED_FRONTEND, packaging_commit=None,
                                      expected_frontend_tree=ACCEPTED_FRONTEND_SUBTREE, output=output)
            self.assertEqual(record["frontend"]["subtree"], ACCEPTED_FRONTEND_SUBTREE)
            self.assertEqual(record["backend"]["commit"], ACCEPTED_BACKEND)
            self.assertEqual(record["packaging"]["source"], "worktree")
            self.assertTrue((output / "frontend" / "app" / "api" / "operator" / "[operation]" / "route.ts").is_file())
            self.assertTrue((output / "backend" / "app" / "schema_migrations.py").is_file())
            self.assertTrue((output / "backend" / "database" / "schema.sql").is_file())
            self.assertTrue((output / "backend" / "packaging" / "backend_serve.py").is_file())
            self.assertTrue((output / "frontend" / "Dockerfile").is_file())
            self.assertFalse((output / "frontend" / "node_modules").exists())
            build_env = (output / "build.env").read_text(encoding="utf-8")
            self.assertIn(f"OAW_FRONTEND_COMMIT={ACCEPTED_FRONTEND}", build_env)
            self.assertIn(f"OAW_FRONTEND_TREE={ACCEPTED_FRONTEND_SUBTREE}", build_env)
            provenance = json.loads((output / "provenance.json").read_text(encoding="utf-8"))
            self.assertRegex(provenance["frontend"]["archive_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(provenance["backend"]["app_subtree"], r"^[0-9a-f]{40}$")

    def test_archive_digests_are_reproducible(self) -> None:
        try:
            self.stage.resolve_commit(REPO_ROOT, ACCEPTED_FRONTEND)
        except self.stage.StageError:
            self.skipTest("accepted frontend revision is not present in this clone")
        records = []
        with tempfile.TemporaryDirectory() as temporary:
            for name in ("first", "second"):
                records.append(self.stage.stage(
                    REPO_ROOT, backend_commit=ACCEPTED_BACKEND, frontend_commit=ACCEPTED_FRONTEND,
                    packaging_commit=None, expected_frontend_tree=ACCEPTED_FRONTEND_SUBTREE,
                    output=Path(temporary) / name))
                if name == "first":
                    time.sleep(1.1)
        for part, key in (("backend", "archive_sha256"), ("backend", "database_archive_sha256"),
                          ("frontend", "archive_sha256")):
            with self.subTest(part=part, key=key):
                self.assertEqual(records[0][part][key], records[1][part][key])

    def test_wrong_frontend_subtree_is_refused(self) -> None:
        try:
            self.stage.resolve_commit(REPO_ROOT, ACCEPTED_FRONTEND)
        except self.stage.StageError:
            self.skipTest("accepted frontend revision is not present in this clone")
        with tempfile.TemporaryDirectory() as temporary, self.assertRaises(self.stage.StageError):
            self.stage.stage(REPO_ROOT, backend_commit=ACCEPTED_BACKEND, frontend_commit=ACCEPTED_BACKEND,
                             packaging_commit=ACCEPTED_BACKEND, expected_frontend_tree=ACCEPTED_FRONTEND_SUBTREE,
                             output=Path(temporary) / "stage")


if __name__ == "__main__":
    unittest.main()
