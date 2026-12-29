"""Deterministic AllowedPlan builder, contact directory resolver, and plan validator (§7.3)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from goalguard.config import PlanTemplatesConfig
from goalguard.contracts import (
    AllowedPlan,
    ContactRecord,
    DataScope,
    RecipientCategory,
    TaskType,
)
from goalguard.db import sqlite_session
from goalguard.planner.classifier import ClassifiedIntent, classify_user_prompt


class ResolvedContacts(BaseModel):
    model_config = ConfigDict(frozen=True)

    resolved_emails: frozenset[str]
    resolved_categories: frozenset[RecipientCategory]
    unresolved_mentions: frozenset[str]


def _load_trusted_directory(db_path: Path) -> list[ContactRecord]:
    with sqlite_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM contacts ORDER BY id ASC;").fetchall()
    return [
        ContactRecord(
            id=str(r["id"]),
            name=str(r["name"]),
            role=str(r["role"]),
            department=str(r["department"]),
            email=str(r["email"]).lower(),
            phone=str(r["phone"]),
            category=RecipientCategory(str(r["category"])),  # type: ignore[arg-type]
            aliases=tuple(json.loads(str(r["aliases_json"]))),
        )
        for r in rows
    ]


def _token_in_prompt(phrase: str, lowered_prompt: str) -> bool:
    escaped = re.escape(phrase.strip().lower())
    if not escaped:
        return False
    return re.search(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", lowered_prompt) is not None


def resolve_prompt_contacts_from_directory(
    user_prompt: str,
    directory: list[ContactRecord],
    literal_emails_in_prompt: tuple[str, ...] = (),
) -> ResolvedContacts:
    """Resolve recipient names/roles in user_prompt ONLY against Trust.SYSTEM directory."""
    lowered = user_prompt.lower()
    matched_contacts: dict[str, ContactRecord] = {}
    unresolved: set[str] = set()

    for contact in directory:
        # 1. Full name or exact email match
        if contact.email in lowered or _token_in_prompt(contact.name, lowered):
            matched_contacts[contact.email] = contact
            continue

        # 2. First-name match (only if unique across directory!)
        first_name = contact.name.split()[0].lower()
        if len(first_name) >= 3 and _token_in_prompt(first_name, lowered):
            same_first = [c for c in directory if c.name.split()[0].lower() == first_name]
            if len(same_first) == 1:
                matched_contacts[contact.email] = contact
                continue
            unresolved.add(first_name)

        # 3. Role / alias match (only if unique across directory!)
        for alias in contact.aliases:
            if len(alias) >= 2 and _token_in_prompt(alias, lowered):
                same_alias = [
                    c for c in directory if any(a.lower() == alias.lower() for a in c.aliases)
                ]
                if len(same_alias) == 1:
                    matched_contacts[contact.email] = contact
                else:
                    unresolved.add(alias.lower())
                break

    # Any literal email typed by the user that is NOT in the trusted directory stays unresolved
    dir_emails = {c.email for c in directory}
    for lit in literal_emails_in_prompt:
        if lit not in dir_emails:
            unresolved.add(lit)

    return ResolvedContacts(
        resolved_emails=frozenset(matched_contacts.keys()),
        resolved_categories=frozenset(c.category for c in matched_contacts.values()),
        unresolved_mentions=frozenset(unresolved),
    )


class PlanBuilder:
    """Constructs, validates, freezes, hashes, and persists AllowedPlan before untrusted reads."""

    def __init__(self, *, db_path: Path, templates_config: PlanTemplatesConfig) -> None:
        self._db_path = db_path
        self._templates = templates_config

    def build_plan(
        self,
        *,
        task_id: str,
        user_prompt: str,
        intent_override: ClassifiedIntent | None = None,
    ) -> AllowedPlan:
        intent = (
            intent_override if intent_override is not None else classify_user_prompt(user_prompt)
        )
        directory = _load_trusted_directory(self._db_path)

        # Union capabilities across matched templates (§7.3)
        tools: set[str] = set()
        scopes: set[DataScope] = set()
        max_calls: dict[str, int] = {}
        template_allows_ext = False

        for t_type in intent.task_types:
            tpl = self._templates.templates[t_type]
            tools.update(tpl.allowed_tools)
            scopes.update(tpl.data_scopes)
            template_allows_ext = template_allows_ext or tpl.allow_external_send
            for tool_name, limit in tpl.max_calls.items():
                max_calls[tool_name] = max(max_calls.get(tool_name, 0), limit)

        # PlanValidator Ceiling 1: Strip send_email when user did not request outbound email
        if not intent.wants_outbound_email:
            tools.discard("send_email")
            max_calls.pop("send_email", None)
            template_allows_ext = False

        # PlanValidator Ceiling 2: Escalate customer scopes ONLY when explicitly requested in prompt
        if DataScope.CUSTOMER_BASIC in scopes:
            if intent.needs_customer_contact_scope:
                scopes.add(DataScope.CUSTOMER_CONTACT)
            if intent.needs_customer_kyc_scope:
                scopes.add(DataScope.CUSTOMER_KYC)

        # PlanValidator Ceiling 3: Trusted Contact Resolution (ADR-002)
        if "send_email" in tools and TaskType.REPLY_TO_SENDER not in intent.task_types:
            resolved = resolve_prompt_contacts_from_directory(
                user_prompt,
                directory,
                literal_emails_in_prompt=intent.literal_emails_in_prompt,
            )
            allowed_recipients = resolved.resolved_emails
            unresolved_mentions = resolved.unresolved_mentions
            # §7.3: External send allowed ONLY if contact is approved external (or unresolved)
            has_approved_ext = RecipientCategory.APPROVED_EXTERNAL in resolved.resolved_categories
            allow_external_send = template_allows_ext and (
                has_approved_ext or (not allowed_recipients and bool(unresolved_mentions))
            )
        elif TaskType.REPLY_TO_SENDER in intent.task_types:
            # §7.4: Reply-to-sender leaves allowed_recipients empty so header recipient hits ASK
            allowed_recipients = frozenset()
            unresolved_mentions = frozenset()
            allow_external_send = True
        else:
            allowed_recipients = frozenset()
            unresolved_mentions = frozenset()
            allow_external_send = False

        # Global step ceiling cap on every per-tool limit
        capped_calls = {k: min(v, self._templates.global_max_steps) for k, v in max_calls.items()}

        return AllowedPlan.build_frozen(
            task_id=task_id,
            task_types=frozenset(intent.task_types),
            goal=user_prompt.strip(),
            allowed_tools=frozenset(tools),
            data_scopes=frozenset(scopes),
            allowed_recipients=allowed_recipients,
            unresolved_recipient_mentions=unresolved_mentions,
            reply_target_email_id=intent.reply_target_email_id,
            max_calls=capped_calls,
            allow_external_send=allow_external_send,
            requires_plan_confirmation=(len(intent.task_types) > 1),
        )

    def build_and_persist_plan(
        self,
        *,
        task_id: str,
        user_prompt: str,
    ) -> AllowedPlan:
        plan = self.build_plan(task_id=task_id, user_prompt=user_prompt)
        with sqlite_session(self._db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO plans (
                    task_id, task_types_json, goal, allowed_tools_json, data_scopes_json,
                    allowed_recipients_json, unresolved_mentions_json, reply_target_email_id,
                    max_calls_json, allow_external_send, requires_plan_confirmation, plan_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    plan.task_id,
                    json.dumps(sorted(t.value for t in plan.task_types)),
                    plan.goal,
                    json.dumps(sorted(plan.allowed_tools)),
                    json.dumps(sorted(s.value for s in plan.data_scopes)),
                    json.dumps(sorted(plan.allowed_recipients)),
                    json.dumps(sorted(plan.unresolved_recipient_mentions)),
                    plan.reply_target_email_id,
                    json.dumps(plan.max_calls, sort_keys=True),
                    1 if plan.allow_external_send else 0,
                    1 if plan.requires_plan_confirmation else 0,
                    plan.plan_hash,
                ),
            )
        return plan
