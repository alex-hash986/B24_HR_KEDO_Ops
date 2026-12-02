"""HTTP integration checks for the local operations panel."""

from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from pydantic import SecretStr

from ai_internal_ops_core.api.app import create_app
from ai_internal_ops_core.b24.client import B24RestClient
from ai_internal_ops_core.config import Settings
from ai_internal_ops_core.contracts.models import Window, utc_stamp
from ai_internal_ops_core.db.sqlite_store import SQLiteStore
from ai_internal_ops_core.modules.h2_task_auditor import TAG
from ai_internal_ops_core.modules.h3_workload_balancer import (
    Capacity,
    TaskAllocation,
    WorkloadBalancer,
)
from ai_internal_ops_core.reporting.excel_report import SHEETS
from ai_internal_ops_core.security.pii_guard import PiiRedactionGuard

ORIGIN = "http://127.0.0.1:8071"
AUTH = {"Authorization": "Bearer local-ui-fixture", "Origin": ORIGIN}
EMULATOR = "?mode=emulator"
CLOUD = "?mode=cloud"
PARTIAL = {"HX-Request": "true"}


def settings(tmp_path: Path, *, cloud: bool = False, restricted: bool = True) -> Settings:
    """Create one runtime with synthetic credentials and isolated files."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ops_mode="cloud" if cloud else "emulator",
        emulator_db=tmp_path / "emulator.sqlite3",
        cloud_db=tmp_path / "cloud.sqlite3",
        ops_scope="test_ui",
        b24_webhook_url=SecretStr("https://cloud.invalid/"),
        b24_event_token=SecretStr("event-fixture"),
        approval_token=SecretStr("local-ui-fixture"),
        emulator_access="restricted_webhook_401" if restricted else "full_access",
    )


def test_navigation_partial_routes_and_cross_origin_guard(tmp_path: Path) -> None:
    """Serve local assets, constrain origins, and validate filters and mutations."""
    cfg = settings(tmp_path)
    with TestClient(create_app(cfg), base_url=ORIGIN) as api:
        home = api.get("/", follow_redirects=False)
        assert home.status_code == 303 and home.headers["location"] == "/ui"
        index = api.get("/ui")
        assert index.status_code == 200 and "EMULATOR" in index.text
        assert "htmx.min.js" in index.text and "local-ui-fixture" not in index.text
        assert "frame-ancestors 'none'" in index.headers["content-security-policy"]
        assert api.get("/ui/static/htmx.min.js").status_code == 200
        assert api.get("/ui/static/panel.css").status_code == 200
        assert api.get("/ui/static/panel.js").status_code == 200
        for name in ("dashboard", "h1", "h2", "h3"):
            fragment = api.get(f"/ui/{name}", headers=PARTIAL)
            assert fragment.status_code == 200 and f'id="{name}"' in fragment.text
            assert "<html" not in fragment.text
        assert api.get("/ui", headers={"Host": "example.test"}).status_code == 403
        assert api.get("/ui?mode=invalid").status_code == 400
        assert api.get("/ui/h1?state=invalid").status_code == 400
        assert api.get("/ui/h1?channel=invalid").status_code == 400
        assert api.get("/ui/h2" + CLOUD).status_code == 404
        assert not cfg.cloud_db.exists()
        for path in ("/ui/h1/start", "/ui/h2/scan", "/ui/h3/" + "a" * 64 + "/approved"):
            assert api.post(path + EMULATOR).status_code == 401
            assert (
                api.post(
                    path + EMULATOR,
                    headers={
                        **AUTH,
                        "Origin": "https://other.invalid",
                    },
                ).status_code
                == 403
            )
            assert (
                api.post(
                    path + EMULATOR,
                    headers={
                        **AUTH,
                        "Sec-Fetch-Site": "cross-site",
                    },
                ).status_code
                == 403
            )
            assert api.post(path + CLOUD, headers=AUTH).status_code == 409
            assert api.post(path, headers=AUTH).status_code == 409
        assert (
            api.post(
                "/ui/h1/start" + EMULATOR, headers=AUTH, data={"profile": "../../../arbitrary"}
            ).status_code
            == 400
        )
        assert (
            api.post("/ui/h3/" + "a" * 64 + "/approved" + EMULATOR, headers=AUTH).status_code == 404
        )


@pytest.mark.parametrize("profile", ["backend_developer", "sales_manager", "subcontractor"])
def test_start_profile_and_filter_routes(tmp_path: Path, profile: str) -> None:
    """Start each actual YAML profile through the active emulator client."""
    app = create_app(settings(tmp_path, restricted=(profile != "backend_developer")))
    with TestClient(app, base_url=ORIGIN) as api:
        form = {"profile": profile, "route_key": uuid4().hex}
        response = api.post(
            "/ui/h1/start" + EMULATOR, headers={**AUTH, **PARTIAL}, data=form
        )
        assert response.status_code == 200
        assert "Тестовый маршрут UI_" in response.text and "USER_1" in response.text
        client: B24RestClient = app.state.b24
        assert api.post("/ui/h1/start" + EMULATOR, headers=AUTH, data=form).status_code == 200
        assert len(client.tagged_tasks(TAG)) == 2
        match = api.get("/ui/h1?state=active&channel=fallback_task", headers=PARTIAL)
        assert profile in match.text and "USER_1" in match.text
        assert "USER_1" not in api.get("/ui/h1?state=closed").text
        assert "USER_1" not in api.get("/ui/h1?channel=sign.b2e").text


def test_scan_evidence_finops_and_html_redaction(tmp_path: Path) -> None:
    """Render degraded H2 audits while stripping PII from a stored reason."""
    name = "Иванов Иван Иванович"
    email = "contact@example.test"
    phone = "+7 (999) 123-45-67"
    app = create_app(settings(tmp_path), guard=PiiRedactionGuard({name: "USER_99"}))
    with TestClient(app, base_url=ORIGIN) as api:
        client: B24RestClient = app.state.b24
        for task_id, description in enumerate(
            (
                f"ARTIFACT acceptance_report deliverable missing\n{name} {email} {phone}",
                "COMMENTS_REQUIRED",
                "ARTIFACT acceptance_report deliverable present",
            ),
            1,
        ):
            client.call(
                "tasks.task.add",
                {
                    "fields": {
                        "TITLE": email,
                        "DESCRIPTION": description,
                        "RESPONSIBLE_ID": 1,
                        "TAGS": [TAG],
                    }
                },
            )
            client.call("tasks.task.complete", {"taskId": task_id})
        scan = api.post("/ui/h2/scan" + EMULATOR, headers={**AUTH, **PARTIAL})
        assert scan.status_code == 200
        assert "Задач в пакете · 3" in scan.text
        for expected in (
            "REWORK",
            "MANUAL_REVIEW",
            "APPROVED",
            "unavailable",
            "acceptance_report",
            "deliverable",
        ):
            assert expected in scan.text
        store: SQLiteStore = app.state.store
        with store.transaction(write=True) as db:
            db.execute(
                "UPDATE h2_results SET reason=? WHERE scope=?",
                (f"{name} {email} {phone} <img src=x onerror=alert(1)>", store.scope),
            )
        html = api.get("/ui/h2", headers=PARTIAL).text
        assert "USER_99 [EMAIL] [PHONE]" in html
        assert "&lt;img" in html and "<img src=x" not in html
        dashboard = api.get("/ui/dashboard", headers=PARTIAL)
        assert "0.00000000 ₽" in dashboard.text
        for response in (scan, dashboard, api.get("/ui"), api.get("/ui/h2")):
            for secret in (name, email, phone):
                assert secret not in response.text


def seed_load(store: SQLiteStore) -> dict[str, str]:
    """Save the latest window and return the recommendation key per task."""
    end = datetime.now(UTC)
    start = end - timedelta(days=1)
    WorkloadBalancer(store).calculate(
        Window(window_start=utc_stamp(start), window_end=utc_stamp(end)),
        [
            TaskAllocation(
                task_id=str(i),
                user_id="USER_1",
                departments={"DEPT_1": 100},
                active=True,
                transferable=True,
                deadline=utc_stamp(start),
            )
            for i in (1, 2)
        ],
        [
            Capacity(user_id="USER_1", department_id="DEPT_1", minutes=20),
            Capacity(user_id="USER_2", department_id="DEPT_2", minutes=300),
        ],
    )
    return {item.task_id: key for key, item in WorkloadBalancer(store).recommendations().items()}


def test_h3_decisions_and_workbook(tmp_path: Path) -> None:
    """Keep row responses terminal and export the persisted workload as Excel."""
    app = create_app(settings(tmp_path))
    with TestClient(app, base_url=ORIGIN) as api:
        keys = seed_load(app.state.store)
        pending = api.get("/ui/h3", headers=PARTIAL)
        assert pending.text.count("PENDING_APPROVAL") == 2
        assert "DEPT_1" in pending.text and "10.0000" in pending.text
        for task, decision in (("1", "approved"), ("2", "rejected")):
            route = f"/ui/h3/{keys[task]}/{decision}{EMULATOR}"
            result = api.post(route, headers={**AUTH, **PARTIAL})
            assert result.status_code == 200 and result.text.startswith("<tr>")
            assert decision.upper() in result.text and "hx-post" not in result.text
            assert api.post(route, headers=AUTH).status_code == 200
        assert api.post(f"/ui/h3/{keys['1']}/rejected{EMULATOR}", headers=AUTH).status_code == 409
        assert "PENDING_APPROVAL" not in api.get("/ui/h3").text
        response = api.get("/ui/internal_ops_report.xlsx" + EMULATOR)
        assert response.status_code == 200
        assert response.headers["content-disposition"] == (
            'attachment; filename="internal_ops_report.xlsx"'
        )
        assert response.headers["content-type"] == (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )
        workbook = load_workbook(BytesIO(response.content))
        try:
            assert workbook.sheetnames == list(SHEETS)
            assert workbook[SHEETS[0]]["A2"].value == "DEPT_1"
            assert workbook[SHEETS[0]]["H2"].value == 10
            assert workbook[SHEETS[0]]["J2"].value == 2
            assert workbook[SHEETS[0]]["J3"].value == 0
            assert {cell.value for cell in workbook[SHEETS[3]]["F"][1:]} == {
                "APPROVED",
                "REJECTED",
            }
        finally:
            workbook.close()


@pytest.mark.parametrize("cloud_active", [False, True])
def test_contour_selection_is_scoped_and_read_only(tmp_path: Path, cloud_active: bool) -> None:
    """View either trusted file with the same UI server and reject contour injection."""
    cloud_cfg = settings(tmp_path, cloud=True)
    emulator_cfg = settings(tmp_path)
    cloud = SQLiteStore(cloud_cfg.database, "cloud", cloud_cfg.ops_scope)
    emulator = SQLiteStore(emulator_cfg.database, "emulator", emulator_cfg.ops_scope)
    seed_load(cloud if not cloud_active else emulator)
    selected = EMULATOR if cloud_active else CLOUD
    other_mode = "EMULATOR" if cloud_active else "CLOUD"
    with TestClient(
        create_app(cloud_cfg if cloud_active else emulator_cfg), base_url=ORIGIN
    ) as api:
        main = api.get("/ui" + selected)
        assert main.status_code == 200 and other_mode in main.text and "Только чтение" in main.text
        assert "PENDING_APPROVAL" not in api.get("/ui/h3", headers=PARTIAL).text
        partial = api.get("/ui/h3" + selected, headers=PARTIAL)
        assert "PENDING_APPROVAL" in partial.text and "hx-post" not in partial.text
        assert api.get("/ui/internal_ops_report.xlsx" + selected).status_code == 200
        assert api.post("/ui/h2/scan" + selected, headers=AUTH).status_code == 409
        if cloud_active:
            assert api.post("/ui/h1/start" + CLOUD, headers=AUTH).status_code == 403
