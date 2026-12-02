"""Provider-independent inference with durable, scoped cost reservations."""

import hashlib
import hmac
from collections.abc import Callable
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from time import monotonic
from typing import Literal, Protocol, TypeVar

from pydantic import Field, TypeAdapter, ValidationError

from ..config import Settings
from ..contracts.models import (
    DTO,
    Code,
    Money,
    Revision,
    TransactionTelemetry,
    canonical_json,
    digest,
    utc_stamp,
)
from ..db.sqlite_store import SQLiteStore

Result = TypeVar("Result", bound=DTO)
Tier = Literal["fast", "smart"]
SCALE = Decimal("100000000")


def cost_units(rubles: Decimal) -> int:
    """Round RUB to the integer storage unit."""
    if not rubles.is_finite() or rubles < 0:
        raise ValueError("invalid RUB cost")
    scaled = (rubles * SCALE).to_integral_value(rounding=ROUND_HALF_UP)
    if scaled >= 2**63:
        raise ValueError("RUB cost exceeds storage range")
    return int(scaled)


class Tariff(DTO):
    """Provider prices per input and output token in RUB."""

    input_rub: Money
    output_rub: Money

    def cost(self, tokens_in: int, tokens_out: int) -> int:
        """Compute cost in 1e-8 RUB."""
        return cost_units(self.input_rub * tokens_in + self.output_rub * tokens_out)


class Usage(DTO):
    """Verified usage of a completed provider attempt."""

    tokens_in: Revision
    tokens_out: Revision


class ProviderReply(DTO):
    """Paid result and verified token counts."""

    output_json: str
    usage: Usage


class ProviderUnavailable(RuntimeError):
    """A provider failure, optionally with known billable usage."""

    def __init__(self, usage: Usage | None = None) -> None:
        super().__init__("provider unavailable")
        self.usage = usage


class Provider(Protocol):
    """Adapter that enforces both input and output token caps before billing."""

    def generate(
        self, model: str, prompt: str, text: str, max_input: int, max_output: int
    ) -> ProviderReply:
        """Run inference or raise ProviderUnavailable."""


class InferenceRequest(DTO):
    """Approved text and bounds for a single stage of a cycle."""

    cycle_id: Code
    stage: Code
    routing_key: Code
    smart_percent: int = Field(ge=0, le=100)
    prompt_version: Code
    prompt: str
    approved_text: str
    max_input: int = Field(gt=0)
    max_output: int = Field(gt=0)


class LLMGateway:
    """Route and meter inference, with a typed deterministic fallback."""

    def __init__(
        self,
        settings: Settings,
        store: SQLiteStore,
        provider: Provider | None,
        tariffs: dict[str, Tariff],
    ) -> None:
        if settings.ops_mode != store.mode or settings.ops_scope != store.scope:
            raise ValueError("gateway scope mismatch")
        self.settings = settings
        self.store = store
        self.provider = provider
        self.tariffs = tariffs.copy()

    def route(self, key: str, smart_percent: int) -> Tier:
        """Use the full HMAC digest for a stable scoped assignment."""
        if not 0 <= smart_percent <= 100 or self.settings.ab_secret is None:
            raise ValueError("A/B routing requires a configured secret and valid percentage")
        material = canonical_json([self.store.scope, key]).encode()
        digest_bytes = hmac.digest(
            self.settings.ab_secret.get_secret_value().encode(), material, "sha256"
        )
        bucket = int.from_bytes(digest_bytes, "big")
        return "smart" if bucket * 100 < smart_percent * (1 << 256) else "fast"

    def _record(
        self,
        req: InferenceRequest,
        attempt: int,
        mode: Literal["llm", "fallback"],
        reason: str | None,
        duration_ms: int = 0,
        usage: Usage | None = None,
        cost: int | None = None,
    ) -> TransactionTelemetry:
        return TransactionTelemetry(
            scope=self.store.scope,
            cycle_id=req.cycle_id,
            stage=req.stage,
            attempt=attempt,
            recorded_at=utc_stamp(datetime.now(UTC)),
            duration_ms=duration_ms,
            mode=mode,
            reason_code=reason,
            tokens_in=0 if mode == "fallback" else (usage.tokens_in if usage else None),
            tokens_out=0 if mode == "fallback" else (usage.tokens_out if usage else None),
            cost_rub_e8=0 if mode == "fallback" else cost,
        )

    def reconcile_usage(
        self,
        cycle_id: str,
        stage: str,
        attempt: int,
        usage: Usage,
    ) -> None:
        """Settle a previously unknown bill from verified provider usage."""
        TypeAdapter(Code).validate_python(cycle_id, strict=True)
        TypeAdapter(Code).validate_python(stage, strict=True)
        TypeAdapter(Revision).validate_python(attempt, strict=True)
        usage = Usage.model_validate(usage.model_dump())
        key = (self.store.scope, cycle_id, stage, attempt)
        with self.store.transaction(write=True) as db:
            row = db.execute(
                """SELECT m.input_rub,m.output_rub,t.cost_rub_e8,t.tokens_in,t.tokens_out
                FROM llm_attempt_manifests m JOIN transaction_telemetry t
                USING(scope,cycle_id,stage,attempt)
                WHERE m.scope=? AND m.cycle_id=? AND m.stage=? AND m.attempt=?""",
                key,
            ).fetchone()
            if row is None:
                raise ValueError("unknown inference attempt")
            if row[2] is not None:
                if row[3:] != (usage.tokens_in, usage.tokens_out):
                    raise ValueError("inference usage already settled")
                return
            tariff = Tariff(input_rub=Decimal(row[0]), output_rub=Decimal(row[1]))
            db.execute(
                """UPDATE transaction_telemetry SET tokens_in=?,tokens_out=?,cost_rub_e8=?,
                reserved_rub_e8=0 WHERE scope=? AND cycle_id=? AND stage=? AND attempt=?""",
                (
                    usage.tokens_in,
                    usage.tokens_out,
                    tariff.cost(usage.tokens_in, usage.tokens_out),
                    *key,
                ),
            )

    def run(
        self,
        req: InferenceRequest,
        output_type: type[Result],
        fallback: Callable[[str], Result],
    ) -> Result:
        """Reserve before calling the provider and validate every returned result."""
        req = InferenceRequest.model_validate(req.model_dump())
        prompt = self.store.guard.redact(req.prompt)
        clean = self.store.guard.redact(req.approved_text)
        model = None
        secret = self.settings.ab_secret
        if secret and secret.get_secret_value():
            tier = self.route(req.routing_key, req.smart_percent)
            model = (
                self.settings.smart_llm_model if tier == "smart" else (self.settings.fast_llm_model)
            )
        tariff = self.tariffs.get(model) if model else None
        budget = cost_units(self.settings.max_cycle_cost_rub)
        reserve = tariff.cost(req.max_input, req.max_output) if tariff else 0
        keys = (self.store.scope, req.cycle_id, req.stage)
        reason = None
        with self.store.transaction(write=True) as db:
            attempt = db.execute(
                """SELECT coalesce(max(attempt),-1)+1 FROM transaction_telemetry
                WHERE scope=? AND cycle_id=? AND stage=?""",
                keys,
            ).fetchone()[0]
            charges = db.execute(
                """SELECT coalesce(cost_rub_e8,reserved_rub_e8) FROM transaction_telemetry
                WHERE scope=? AND cycle_id=?""",
                keys[:2],
            )
            total = sum(amount for (amount,) in charges)
            if budget == 0 or total + reserve > budget:
                reason = "budget"
            elif self.provider is None:
                reason = "provider_unavailable"
            elif model is None or tariff is None:
                reason = "routing_or_tariff_unavailable"
            if reason:
                self.store.insert_telemetry(db, self._record(req, attempt, "fallback", reason))
            else:
                prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()
                manifest = digest({"prompt_sha256": prompt_hash, "version": req.prompt_version})
                db.execute(
                    "INSERT OR IGNORE INTO prompt_manifests VALUES (?,?,?,?)",
                    (self.store.scope, manifest, prompt_hash, req.prompt_version),
                )
                self.store.insert_telemetry(
                    db,
                    self._record(req, attempt, "llm", "reserved"),
                    reserve,
                )
                assert tariff is not None
                db.execute(
                    "INSERT INTO llm_attempt_manifests VALUES (?,?,?,?,?,?,?,?)",
                    (
                        *keys,
                        attempt,
                        manifest,
                        model,
                        str(tariff.input_rub),
                        str(tariff.output_rub),
                    ),
                )
        if reason:
            return output_type.model_validate(fallback(clean).model_dump())
        assert model is not None and tariff is not None and self.provider is not None
        start = monotonic()
        usage = None
        output = None
        try:
            reply = self.provider.generate(model, prompt, clean, req.max_input, req.max_output)
            usage = reply.usage
            if usage.tokens_in > req.max_input or usage.tokens_out > req.max_output:
                reason = "provider_limit_exceeded"
            else:
                output = output_type.model_validate_json(reply.output_json)
        except ProviderUnavailable as exc:
            usage = exc.usage
            reason = "provider_unavailable"
        except ValidationError:
            reason = "invalid_response"
        cost = tariff.cost(usage.tokens_in, usage.tokens_out) if usage is not None else None
        with self.store.transaction(write=True) as db:
            db.execute(
                """UPDATE transaction_telemetry SET duration_ms=?, reason_code=?, tokens_in=?,
                tokens_out=?, cost_rub_e8=?, reserved_rub_e8=?
                WHERE scope=? AND cycle_id=? AND stage=? AND attempt=?""",
                (
                    int((monotonic() - start) * 1000),
                    reason,
                    usage.tokens_in if usage else None,
                    usage.tokens_out if usage else None,
                    cost,
                    reserve if cost is None else 0,
                    *keys,
                    attempt,
                ),
            )
            if reason:
                db.execute(
                    """INSERT INTO transaction_telemetry
                    SELECT ?,?,?,coalesce(max(attempt),-1)+1,?,0,'fallback',?,0,0,0,0
                    FROM transaction_telemetry WHERE scope=? AND cycle_id=? AND stage=?""",
                    (*keys, utc_stamp(datetime.now(UTC)), reason, *keys),
                )
        if output is None:
            return output_type.model_validate(fallback(clean).model_dump())
        return output
