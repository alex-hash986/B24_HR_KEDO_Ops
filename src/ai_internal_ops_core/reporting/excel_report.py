"""Write a redacted four-sheet Excel report from scoped operations data."""

from argparse import ArgumentParser
from collections.abc import Iterable
from decimal import Decimal
from itertools import chain
from math import ceil
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TypeAlias

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.workbook.properties import CalcProperties
from openpyxl.worksheet.worksheet import Worksheet
from pydantic import TypeAdapter

from ..config import Settings
from ..contracts.models import EvidenceRef
from ..db.sqlite_store import SQLiteStore
from ..modules.h3_workload_balancer import Workload, WorkloadBalancer, WorkloadInput

SHEETS = (
    "Сводка по отделам",
    "Маршруты КЭДО и онбординг",
    "Аудит качества задач",
    "Рекомендации по балансировке",
)
CellValue: TypeAlias = str | int | bool | Decimal | None


def _populate(
    sheet: Worksheet,
    store: SQLiteStore,
    headers: tuple[str, ...],
    rows: Iterable[Iterable[CellValue]],
) -> None:
    widths = [max(16, len(header) + 4) for header in headers]
    text_rows: dict[int, list[tuple[int, str]]] = {}
    for row_no, values in enumerate(chain((headers,), rows), 1):
        for column, value in enumerate(values, 1):
            if isinstance(value, str):
                value = ILLEGAL_CHARACTERS_RE.sub("", store.guard.redact(value))
            cell = sheet.cell(row_no, column, value)
            if isinstance(value, str):
                # Retain the literal data type even for strings starting with '='.
                cell.data_type = "s"
                longest_line = max((len(line) for line in value.splitlines()), default=0)
                widths[column - 1] = max(widths[column - 1], min(70, longest_line + 4))
                if row_no > 1:
                    text_rows.setdefault(row_no, []).append((column, value))
            elif isinstance(value, Decimal):
                # Excel stores 15 significant digits. Keep larger exact values as text.
                if len(value.normalize().as_tuple().digits) > 15:
                    cell.value = format(value, "f")
                    cell.data_type = "s"
                else:
                    cell.number_format = (
                        "0.00000000" if (column == 8 and sheet.title == SHEETS[2]) else "0.0000"
                    )
            if row_no == 1:
                cell.font = Font(name="Helvetica Neue", size=10, bold=True, color="FFFFFF")
                cell.fill = PatternFill("solid", fgColor="234461")
            else:
                cell.font = Font(name="Helvetica Neue", size=10)
            cell.alignment = Alignment(vertical="center", wrap_text=True)
    for row_no, cells in text_rows.items():
        lines = max(
            sum(max(1, ceil(len(line) / (widths[col - 1] - 4))) for line in value.split("\n"))
            for col, value in cells
        )
        sheet.row_dimensions[row_no].height = min(360, max(1, lines) * 14)
    for column, width in enumerate(widths, 1):
        sheet.column_dimensions[get_column_letter(column)].width = max(width, 16)
    sheet.freeze_panes = "B2"
    sheet.auto_filter.ref = sheet.dimensions


def _evidence_label(payload: str | None) -> str | None:
    if payload is None:
        return None
    refs = TypeAdapter(list[EvidenceRef]).validate_json(payload)
    labels = {
        "checklist_item": "Открытый пункт",
        "specification_artifact": "Отсутствует артефакт",
    }
    return "\n".join(f"{labels[ref.kind]} · {ref.ref_id} · {ref.criterion_id}" for ref in refs)


def build_workbook(store: SQLiteStore, workload: Workload) -> Workbook:
    """Build the operational report with numeric metrics and exact costs."""
    if any(index.scope != store.scope for index in workload.departments):
        raise ValueError("report scope mismatch")
    with store.transaction() as db:
        routes = db.execute(
            """SELECT r.id,r.employee_id,h.department_id,r.profile_id,r.profile_version,
                CASE r.channel WHEN 'approval_task' THEN 'fallback_task'
                WHEN 'kedo' THEN 'sign.b2e' ELSE r.channel END,
                r.state,s.step_id,s.deadline,s.state,s.task_id,s.escalated_at
            FROM kedo_routes r JOIN h1_runs h ON r.scope=h.scope AND r.id=h.route_id
            LEFT JOIN h1_steps s ON r.scope=s.scope AND r.id=s.route_id
            WHERE r.scope=? ORDER BY r.id,s.step_id""",
            (store.scope,),
        ).fetchall()
        audits = db.execute(
            """SELECT a.task_id,a.snapshot_revision,coalesce(r.recorded_at,s.captured_at),
                a.decision,a.evidence_json,a.state,s.comments_state,
                CASE WHEN count(t.attempt)=0 OR sum(t.cost_rub_e8 IS NULL)>0
                     THEN NULL ELSE sum(t.cost_rub_e8) END,
                max(CASE WHEN t.mode='fallback' THEN 1 ELSE 0 END),r.reason
            FROM h2_audits a
            JOIN task_snapshots s ON a.scope=s.scope AND a.task_id=s.task_id
                AND a.snapshot_revision=s.revision
            LEFT JOIN h2_results r ON r.scope=a.scope AND r.audit_key=a.idempotency_key
            LEFT JOIN transaction_telemetry t ON t.scope=a.scope AND t.cycle_id=a.idempotency_key
            WHERE a.scope=? GROUP BY a.idempotency_key
            ORDER BY a.task_id,a.snapshot_revision""",
            (store.scope,),
        ).fetchall()
    workbook = Workbook()
    workbook.calculation = CalcProperties(calcMode="autoNoTable", iterate=True)
    default_sheet = workbook.active
    assert default_sheet is not None
    workbook.remove(default_sheet)
    _populate(
        workbook.create_sheet(SHEETS[0]),
        store,
        (
            "Отдел",
            "Начало окна (UTC)",
            "Конец окна (UTC)",
            "Спрос, мин",
            "Мощность, мин",
            "Проверено",
            "Возвращено",
            "DepartmentLoadIndex",
            "ReworkRate",
            "Просроченные задачи",
            "Просроченные маршруты",
            "Пропуски данных",
        ),
        (
            (
                item.department_id,
                item.window_start,
                item.window_end,
                item.demand_minutes,
                item.capacity_minutes,
                item.reviewed_count,
                item.reworked_count,
                item.department_load_index,
                item.rework_rate,
                workload.overdue.get(item.department_id, workload.details_default),
                workload.onboarding_overdue.get(item.department_id, workload.details_default),
                workload.incomplete.get(item.department_id, workload.details_default),
            )
            for item in workload.departments
        ),
    )
    _populate(
        workbook.create_sheet(SHEETS[1]),
        store,
        (
            "Маршрут",
            "Сотрудник",
            "Отдел",
            "Профиль",
            "Версия",
            "Канал",
            "Статус",
            "Шаг",
            "Срок SLA (UTC)",
            "Статус шага",
            "Задача",
            "Эскалация (UTC)",
        ),
        routes,
    )
    _populate(
        workbook.create_sheet(SHEETS[2]),
        store,
        (
            "Задача",
            "Ревизия",
            "Дата (UTC)",
            "Решение",
            "Основания",
            "Переход",
            "Комментарии",
            "Стоимость цикла, ₽",
            "Fallback 0 ₽",
            "Пометка",
        ),
        (
            (
                *row[:3],
                row[3].upper() if row[3] else None,
                _evidence_label(row[4]),
                *row[5:7],
                Decimal(row[7]).scaleb(-8) if row[7] is not None else None,
                bool(row[8]),
                row[9],
            )
            for row in audits
        ),
    )
    _populate(
        workbook.create_sheet(SHEETS[3]),
        store,
        (
            "Рекомендация",
            "Задача",
            "Исходный отдел",
            "Целевой отдел",
            "Основания",
            "Статус",
            "Начало окна (UTC)",
            "Конец окна (UTC)",
        ),
        (
            (
                key,
                item.task_id,
                item.source_department_id,
                item.proposed_department_id,
                ", ".join(item.reason_codes),
                {"pending": "PENDING_APPROVAL", "approved": "APPROVED", "rejected": "REJECTED"}[
                    item.approval_state
                ],
                item.window.window_start,
                item.window.window_end,
            )
            for key, item in WorkloadBalancer(store).recommendations().items()
        ),
    )
    return workbook


def write_excel_report(store: SQLiteStore, workload: Workload, destination: Path) -> Path:
    """Atomically save the operational report to the requested destination."""
    workbook = build_workbook(store, workload)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=destination.parent, suffix=".xlsx", delete=False) as stream:
        temporary = Path(stream.name)
    try:
        workbook.save(temporary)
        temporary.replace(destination)
    finally:
        workbook.close()
        temporary.unlink(missing_ok=True)
    return destination


def main() -> None:
    """Calculate and export the report from a reviewed local planning file."""
    parser = ArgumentParser(description=main.__doc__)
    parser.add_argument("planning_file", type=Path)
    parser.add_argument("--output", type=Path, default=Path("var/internal_ops_report.xlsx"))
    parser.add_argument("--mode", choices=("emulator", "cloud"))
    args = parser.parse_args()
    cfg = Settings(ops_mode=args.mode) if args.mode else Settings()
    store = SQLiteStore(cfg.database, cfg.ops_mode, cfg.ops_scope)
    planning = WorkloadInput.model_validate_json(args.planning_file.read_text(encoding="utf-8"))
    workload = WorkloadBalancer(store).calculate(
        planning.window, planning.tasks, planning.capacities
    )
    write_excel_report(store, workload, args.output)
    print(args.output)


if __name__ == "__main__":
    main()
