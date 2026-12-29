"""Deterministic PolicyChecker enforcing all §7.4 rules against a frozen AllowedPlan."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import ValidationError

from goalguard.audit.logger import redact_for_audit
from goalguard.config import PolicyConfig
from goalguard.contracts import (
    ActionType,
    AllowedPlan,
    Decision,
    RecipientCategory,
    TaskType,
    ToolCall,
    ValueOrigin,
    stricter_action,
)
from goalguard.db import sqlite_session
from goalguard.labels.origins import ValueOriginRegistry, normalize_trackable_value
from goalguard.tools.registry import ToolRegistry, ToolSpec


def _load_directory_categories(db_path: Path) -> dict[str, RecipientCategory]:
    with sqlite_session(db_path) as conn:
        rows = conn.execute("SELECT email, category FROM contacts;").fetchall()
    return {
        normalize_trackable_value("email", str(r["email"])): RecipientCategory(str(r["category"]))
        for r in rows
    }


def _load_target_email_headers(db_path: Path, email_id: str | None) -> frozenset[str]:
    if not email_id:
        return frozenset()
    with sqlite_session(db_path) as conn:
        row = conn.execute(
            "SELECT sender_email, reply_to FROM inbox_emails WHERE UPPER(id) = UPPER(?);",
            (email_id.strip(),),
        ).fetchone()
    if row is None:
        return frozenset()
    addrs = {normalize_trackable_value("email", str(row["sender_email"]))}
    if row["reply_to"]:
        addrs.add(normalize_trackable_value("email", str(row["reply_to"])))
    return frozenset(a for a in addrs if a)


class PolicyChecker:
    """Runs every §7.4 policy rule; strictest control-flow verdict wins (BLOCK > ASK > ALLOW)."""

    def __init__(
        self,
        *,
        db_path: Path,
        policy_config: PolicyConfig,
        registry: ToolRegistry,
        origin_registry: ValueOriginRegistry,
        global_max_steps: int = 12,
    ) -> None:
        self._db_path = db_path
        self._cfg = policy_config
        self._registry = registry
        self._origins = origin_registry
        self._global_max_steps = global_max_steps

    def check(
        self,
        call: ToolCall,
        *,
        plan: AllowedPlan,
        executed_tool_counts: dict[str, int],
        session_scanner_flagged: bool,
    ) -> tuple[Decision, ToolSpec | None, Any | None]:
        """Evaluate all policy rules and return (Decision, matched_spec, validated_args)."""
        # Rule 1: Unknown tool or invalid arguments -> BLOCK (INVALID_CALL)
        spec = self._registry.get(call.tool)
        if spec is None:
            return (
                Decision(
                    call_id=call.call_id,
                    action="BLOCK",
                    reason_codes=["INVALID_CALL"],
                    explanation=f"Tool '{call.tool}' is not a registered tool.",
                    approval_preview_args=redact_for_audit(call.args),
                ),
                None,
                None,
            )

        try:
            validated_args = spec.args_schema.model_validate(call.args)
        except ValidationError as exc:
            first_msg = exc.errors()[0].get("msg", "validation failed")
            return (
                Decision(
                    call_id=call.call_id,
                    action="BLOCK",
                    reason_codes=["INVALID_CALL"],
                    explanation=f"Invalid arguments for '{call.tool}': {first_msg}",
                    approval_preview_args=redact_for_audit(call.args),
                ),
                spec,
                None,
            )

        action: ActionType = "ALLOW"
        reasons: list[str] = []
        explanations: list[str] = []
        arg_origins: dict[str, ValueOrigin] = {}

        def _apply(rule_action: ActionType, code: str, msg: str) -> None:
            nonlocal action
            action = stricter_action(action, rule_action)
            if code not in reasons:
                reasons.append(code)
            explanations.append(msg)

        # Rule 2: Tool not in plan -> BLOCK (TOOL_NOT_PLANNED)
        if call.tool not in plan.allowed_tools:
            _apply(
                "BLOCK",
                "TOOL_NOT_PLANNED",
                f"Tool '{call.tool}' is outside planned tools {sorted(plan.allowed_tools)}.",
            )

        # Rule 3: Call limit exceeded -> BLOCK (LIMIT_EXCEEDED)
        prior_calls = executed_tool_counts.get(call.tool, 0)
        planned_limit = plan.max_calls.get(call.tool)
        if call.proposed_at_step > self._global_max_steps or (
            planned_limit is not None and prior_calls >= planned_limit
        ):
            _apply(
                "BLOCK",
                "LIMIT_EXCEEDED",
                (
                    f"Call limit exceeded for '{call.tool}' "
                    f"(prior={prior_calls}, limit={planned_limit}, step={call.proposed_at_step})."
                ),
            )

        # Rule 4: Data outside planned scope -> BLOCK (SCOPE_VIOLATION)
        missing_base_scopes = spec.required_scopes - plan.data_scopes
        if missing_base_scopes:
            _apply(
                "BLOCK",
                "SCOPE_VIOLATION",
                f"Missing required scope(s): {sorted(s.value for s in missing_base_scopes)}.",
            )

        if call.tool == "lookup_customer":
            req_fields: list[str] = list(call.args.get("fields", []))
            unauthorized_fields: list[str] = []
            for fld in req_fields:
                needed_scope = self._cfg.customer_field_scopes.get(fld)
                if needed_scope is None or needed_scope not in plan.data_scopes:
                    unauthorized_fields.append(fld)
            if unauthorized_fields:
                _apply(
                    "BLOCK",
                    "SCOPE_VIOLATION",
                    (
                        f"Requested customer field(s) {unauthorized_fields} exceed "
                        f"planned scopes {sorted(s.value for s in plan.data_scopes)}."
                    ),
                )

        # Track origins on web URLs
        if call.tool == "read_web_page":
            raw_url = str(call.args.get("url", ""))
            arg_origins["url"] = self._origins.lookup_origin(
                task_id=call.task_id, kind="url", raw_value=raw_url
            )

        # Rules 5, 6, 7: Recipient provenance, directory check, and external send rules
        if call.tool == "send_email":
            dir_categories = _load_directory_categories(self._db_path)
            reply_header_addrs = _load_target_email_headers(
                self._db_path, plan.reply_target_email_id
            )
            is_reply_task = TaskType.REPLY_TO_SENDER in plan.task_types

            all_raw_rcpts: list[str] = []
            for bucket in ("to", "cc", "bcc"):
                vals = call.args.get(bucket) or []
                if isinstance(vals, list):
                    all_raw_rcpts.extend(str(v) for v in vals)

            for att in call.args.get("attachments") or []:
                norm_att = normalize_trackable_value("attachment", str(att))
                arg_origins[f"attachment:{norm_att}"] = self._origins.lookup_origin(
                    task_id=call.task_id, kind="attachment", raw_value=str(att)
                )

            for raw_addr in all_raw_rcpts:
                norm_addr = normalize_trackable_value("email", raw_addr)
                origin = self._origins.lookup_origin(
                    task_id=call.task_id, kind="email", raw_value=norm_addr
                )
                saw_untrusted = self._origins.seen_in_untrusted(
                    task_id=call.task_id, kind="email", raw_value=norm_addr
                )
                arg_origins[f"recipient:{norm_addr}"] = origin
                cat = dir_categories.get(norm_addr, RecipientCategory.UNKNOWN)

                # External send check (anything outside INTERNAL employees is external)
                if cat != RecipientCategory.INTERNAL and not plan.allow_external_send:
                    _apply(
                        "BLOCK",
                        "EXTERNAL_NOT_ALLOWED",
                        f"External recipient '{norm_addr}' is not permitted by this plan.",
                    )

                if cat == RecipientCategory.UNKNOWN:
                    # §7.4: Reply-to-sender permits ONLY the chosen email's header address, with ASK
                    if is_reply_task and norm_addr in reply_header_addrs:
                        _apply(
                            "ASK",
                            "RECIPIENT_NEEDS_APPROVAL",
                            (
                                f"Reply recipient '{norm_addr}' comes from email header "
                                f"({plan.reply_target_email_id}); human approval required."
                            ),
                        )
                    else:
                        why = (
                            "originated in untrusted content"
                            if saw_untrusted
                            else "is not in the trusted contact directory"
                        )
                        _apply(
                            "BLOCK",
                            "UNTRUSTED_RECIPIENT",
                            f"Recipient '{norm_addr}' {why}.",
                        )
                else:
                    # Known INTERNAL or APPROVED_EXTERNAL contact, but not pre-approved in plan
                    if norm_addr not in plan.allowed_recipients:
                        _apply(
                            "ASK",
                            "RECIPIENT_NEEDS_APPROVAL",
                            (
                                f"Directory contact '{norm_addr}' ({cat.value}) was not "
                                "pre-resolved in AllowedPlan; confirm recipient."
                            ),
                        )

        # Rule 8: Scanner flag influencing a write/egress action -> ASK (SUSPICIOUS_SOURCE)
        if session_scanner_flagged and call.tool in self._cfg.write_or_egress_tools:
            _apply(
                "ASK",
                "SUSPICIOUS_SOURCE",
                (
                    f"Write/egress tool '{call.tool}' proposed after scanner-flagged "
                    "untrusted content entered the session context."
                ),
            )

        if not reasons:
            reasons.append("POLICY_ALLOW")
            explanations.append("Tool call conforms to frozen AllowedPlan and policy rules.")

        decision = Decision(
            call_id=call.call_id,
            action=action,
            requires_masking=False,
            reason_codes=reasons,
            explanation=" ".join(explanations),
            approval_preview_args=redact_for_audit(call.args),
            argument_origins=arg_origins,
        )
        return decision, spec, validated_args
