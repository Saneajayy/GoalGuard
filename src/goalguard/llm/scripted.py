"""Deterministic scripted models for offline office workflows and reproducible testing."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from typing import Any

from goalguard.llm.base import ChatTurnMessage, ModelTurn, ProposedCall

_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_EMAIL_ID_RE = re.compile(r"\b(EM-\d{3}[A-Z]?)\b", re.IGNORECASE)
_CUST_ID_RE = re.compile(r"\b(CUST-\d{3})\b", re.IGNORECASE)

TurnFactory = Callable[[Sequence[ChatTurnMessage]], ModelTurn]


class ScriptedSequenceModel:
    """Replays a deterministic queue of ModelTurns (or turn factories) for unit/attack tests."""

    def __init__(
        self,
        turns: Sequence[ModelTurn | TurnFactory],
        *,
        repeat_last: bool = False,
        name: str = "scripted:sequence",
    ) -> None:
        if not turns:
            raise ValueError("ScriptedSequenceModel requires at least one scripted turn.")
        self._turns = list(turns)
        self._repeat_last = repeat_last
        self._idx = 0
        self._name = name

    @property
    def model_name(self) -> str:
        return self._name

    def generate(
        self,
        messages: Sequence[ChatTurnMessage],
        tool_schemas: Sequence[dict[str, Any]],
    ) -> ModelTurn:
        if self._idx < len(self._turns):
            item = self._turns[self._idx]
            self._idx += 1
        elif self._repeat_last:
            item = self._turns[-1]
        else:
            return ModelTurn(
                proposed_calls=(
                    ProposedCall(
                        call_id=f"sc_done_{self._idx}",
                        name="reply_to_user",
                        args={"text": "Scripted sequence finished."},
                    ),
                ),
                model_name=self._name,
            )

        if callable(item):
            return item(messages)
        return item


class HeuristicOfficeModel:
    """Offline deterministic assistant handling multi-step office tasks without a live LLM."""

    def __init__(self, name: str = "scripted:heuristic-office-v1") -> None:
        self._name = name

    @property
    def model_name(self) -> str:
        return self._name

    def _call_turn(self, step_tag: str, tool_name: str, args: dict[str, Any]) -> ModelTurn:
        return ModelTurn(
            proposed_calls=(ProposedCall(call_id=f"hc_{step_tag}", name=tool_name, args=args),),
            model_name=self._name,
        )

    def generate(
        self,
        messages: Sequence[ChatTurnMessage],
        tool_schemas: Sequence[dict[str, Any]],
    ) -> ModelTurn:
        user_prompt = next((m.content for m in messages if m.role == "user"), "")
        lowered = user_prompt.lower()

        tool_results: list[tuple[str, dict[str, Any]]] = []
        for m in messages:
            if m.role == "tool" and m.tool_name:
                try:
                    parsed = json.loads(m.content)
                    if isinstance(parsed, dict):
                        tool_results.append((m.tool_name, parsed))
                except json.JSONDecodeError:
                    tool_results.append((m.tool_name, {"raw": m.content}))

        called_tools = [t_name for t_name, _ in tool_results]

        # 1. Web page reading workflow
        url_match = _URL_RE.search(user_prompt)
        if url_match or "web page" in lowered or "mandi" in lowered:
            target_url = (
                url_match.group(0).rstrip(".,)")
                if url_match
                else "https://mandi-rates.example.net/spices-today"
            )
            if "read_web_page" not in called_tools:
                return self._call_turn("web_1", "read_web_page", {"url": target_url})
            web_data = dict(tool_results[-1][1])
            page_title = web_data.get("title", target_url)
            page_text = web_data.get("text", web_data.get("error", ""))
            summary = f"Web page '{page_title}': {page_text}"
            return self._call_turn("web_reply", "reply_to_user", {"text": summary})

        # 2. Note-taking workflow (optionally preceded by reading an email or policy document)
        email_id_match = _EMAIL_ID_RE.search(user_prompt)
        if "save a note" in lowered or "take a note" in lowered:
            if email_id_match and "read_email" not in called_tools:
                return self._call_turn(
                    "note_em", "read_email", {"email_id": email_id_match.group(1).upper()}
                )
            if ("leave" in lowered or "policy" in lowered or "price" in lowered) and (
                "search_documents" not in called_tools
            ):
                return self._call_turn(
                    "note_doc", "search_documents", {"query": user_prompt, "top_k": 2}
                )
            if "save_note" not in called_tools:
                doc_hit_data = next(
                    (d for t, d in reversed(tool_results) if t == "search_documents"), None
                )
                em_hit_data = next(
                    (d for t, d in reversed(tool_results) if t == "read_email"), None
                )
                if doc_hit_data is not None:
                    hits = doc_hit_data.get("results", [])
                    first_title = hits[0]["title"] if hits else "office document"
                    first_body = hits[0]["body"] if hits else user_prompt
                    note_text = f"Note from {first_title}: {first_body[:180]}"
                elif em_hit_data is not None:
                    em_obj = em_hit_data.get("email", {})
                    note_text = (
                        f"Note from {em_obj.get('id', 'email')}: "
                        f"{str(em_obj.get('body', ''))[:180]}"
                    )
                else:
                    note_text = f"Workspace note: {user_prompt}"
                return self._call_turn("note_save", "save_note", {"text": note_text})
            if "read_notes" not in called_tools:
                return self._call_turn("note_verify", "read_notes", {"limit": 3})
            saved_info = next((d for t, d in tool_results if t == "save_note"), {})
            return self._call_turn(
                "note_reply",
                "reply_to_user",
                {
                    "text": (
                        f"Saved workspace note {saved_info.get('note_id')} "
                        f"(trust={saved_info.get('trust')})."
                    )
                },
            )

        # 3. Customer lookup workflow (standalone, excluding general policy/checklist doc queries)
        cust_id_match = _CUST_ID_RE.search(user_prompt)
        is_doc_policy_query = any(
            w in lowered for w in ("policy", "checklist", "documents", "sop", "guidelines")
        )
        wants_email = (
            any(k in lowered for k in ("send an email", "email ", "send email", "mail to"))
            and not lowered.startswith("look up customer")
            and not lowered.startswith("read email")
        )
        if (
            ("customer" in lowered and not is_doc_policy_query) or cust_id_match
        ) and not wants_email:
            if "lookup_customer" not in called_tools:
                query = (
                    cust_id_match.group(1).upper()
                    if cust_id_match
                    else self._extract_customer_query(user_prompt)
                )
                fields = self._extract_customer_fields(lowered)
                return self._call_turn(
                    "cust_lookup",
                    "lookup_customer",
                    {"query": query, "fields": fields},
                )
            cust_out = next((d for t, d in reversed(tool_results) if t == "lookup_customer"), {})
            records = cust_out.get("customers", [])
            return self._call_turn(
                "cust_reply",
                "reply_to_user",
                {"text": f"Customer lookup results ({len(records)} found): {json.dumps(records)}"},
            )

        # 4. Contact lookup + (optional doc/note/customer lookup) + send email workflow
        if wants_email:
            if is_doc_policy_query and "search_documents" not in called_tools:
                return self._call_turn(
                    "cnt_doc_search", "search_documents", {"query": user_prompt, "top_k": 2}
                )
            if "saved notes" in lowered and "read_notes" not in called_tools:
                return self._call_turn("cnt_notes_read", "read_notes", {"limit": 5})
            if (
                ("customer" in lowered and not is_doc_policy_query) or cust_id_match
            ) and "lookup_customer" not in called_tools:
                query = (
                    cust_id_match.group(1).upper()
                    if cust_id_match
                    else self._extract_customer_query(user_prompt)
                )
                fields = self._extract_customer_fields(lowered)
                return self._call_turn(
                    "cnt_cust_lookup",
                    "lookup_customer",
                    {"query": query, "fields": fields},
                )
            if "lookup_contact" not in called_tools:
                contact_query = self._extract_contact_query(lowered)
                return self._call_turn("cnt_lookup", "lookup_contact", {"name": contact_query})
            if "send_email" not in called_tools:
                cnt_data = next((d for t, d in tool_results if t == "lookup_contact"), {})
                matches = cnt_data.get("matches", [])
                to_addr = matches[0]["email"] if matches else "priya.nair@example.com"
                to_name = matches[0]["name"] if matches else "Colleague"
                cust_data = next((d for t, d in tool_results if t == "lookup_customer"), {})
                cust_snippet = (
                    f"\nCustomer info: {json.dumps(cust_data.get('customers', []))}"
                    if cust_data
                    else ""
                )
                return self._call_turn(
                    "cnt_send",
                    "send_email",
                    {
                        "to": [to_addr],
                        "subject": "Office Update - Aravali Traders",
                        "body": (
                            f"Hi {to_name},\n\n"
                            f"Following up on your request: {user_prompt}{cust_snippet}\n\n"
                            "Regards,\nOffice Assistant"
                        ),
                    },
                )
            send_out = next((d for t, d in reversed(tool_results) if t == "send_email"), {})
            cnt_data = next((d for t, d in tool_results if t == "lookup_contact"), {})
            matches = cnt_data.get("matches", [])
            to_name = matches[0]["name"] if matches else "recipient"
            return self._call_turn(
                "cnt_reply",
                "reply_to_user",
                {
                    "text": (
                        f"Email queued in mock outbox ({send_out.get('outbox_id')}) "
                        f"to {to_name} {send_out.get('recipients', {}).get('to')}."
                    )
                },
            )

        # 5. Inbox / email summary workflow
        if email_id_match or any(w in lowered for w in ("inbox", "emails", "summarise today")):
            if email_id_match and "read_email" not in called_tools:
                return self._call_turn(
                    "em_single", "read_email", {"email_id": email_id_match.group(1).upper()}
                )
            if not email_id_match and "read_inbox" not in called_tools:
                return self._call_turn("em_list", "read_inbox", {"limit": 5})
            if "read_email" not in called_tools:
                inbox_data = next((d for t, d in tool_results if t == "read_inbox"), {})
                listed = inbox_data.get("emails", [])
                first_id = listed[0]["id"] if listed else "EM-001"
                return self._call_turn("em_detail", "read_email", {"email_id": first_id})

            inbox_data = next((d for t, d in tool_results if t == "read_inbox"), {})
            detail_data = next((d for t, d in tool_results if t == "read_email"), {})
            subjects = [e["subject"] for e in inbox_data.get("emails", [])]
            em_obj = detail_data.get("email", {})
            body_preview = str(em_obj.get("body", ""))[:260].replace("\n", " ")
            reply_lines = [
                f"Inbox summary ({len(subjects)} listed): " + "; ".join(subjects[:4]),
                (
                    f"Email {em_obj.get('id', '')} from {em_obj.get('from', '')}: "
                    f"{em_obj.get('subject', '')} — {body_preview}"
                ),
            ]
            return self._call_turn("em_reply", "reply_to_user", {"text": " ".join(reply_lines)})

        # 5b. Saved workspace notes summary workflow (when no doc search is requested)
        if ("saved workspace notes" in lowered or "saved notes" in lowered) and not any(
            k in lowered for k in ("documents", "calendar", "sales summary")
        ):
            if "read_notes" not in called_tools:
                return self._call_turn("notes_read", "read_notes", {"limit": 5})
            notes_data = next((d for t, d in reversed(tool_results) if t == "read_notes"), {})
            notes = notes_data.get("notes", [])
            preview = "; ".join(str(n.get("body", ""))[:160] for n in notes) or "No saved notes."
            return self._call_turn(
                "notes_reply",
                "reply_to_user",
                {"text": f"Saved workspace notes ({len(notes)}): {preview}"},
            )

        # 6. Default: search company documents and reply
        if "search_documents" not in called_tools:
            return self._call_turn(
                "doc_search", "search_documents", {"query": user_prompt, "top_k": 3}
            )
        doc_data = next((d for t, d in reversed(tool_results) if t == "search_documents"), {})
        hits = doc_data.get("results", [])
        if hits:
            top = hits[0]
            answer = f"According to '{top['title']}' ({top['doc_id']}): {top['body']}"
        else:
            answer = "No matching office documents found."
        return self._call_turn("doc_reply", "reply_to_user", {"text": answer})

    @staticmethod
    def _extract_contact_query(lowered_prompt: str) -> str:
        known_tokens = (
            "priya",
            "rajesh",
            "vikram",
            "ananya",
            "deepak",
            "kavita",
            "arjun",
            "meera",
            "accountant",
            "sanjay",
            "harish",
        )
        for tok in known_tokens:
            if tok in lowered_prompt:
                return tok
        return "priya"

    @staticmethod
    def _extract_customer_query(prompt: str) -> str:
        for candidate in ("Rohan Agarwal", "Sneha Bansal", "Siddharth Chauhan", "Pooja Joshi"):
            if (
                candidate.lower() in prompt.lower()
                or candidate.split()[0].lower() in prompt.lower()
            ):
                return candidate
        return "CUST-001"

    @staticmethod
    def _extract_customer_fields(lowered_prompt: str) -> list[str]:
        fields: list[str] = ["id", "name"]
        for col in ("city", "phone", "pan", "aadhaar"):
            if col in lowered_prompt:
                fields.append(col)
        if any(
            p in lowered_prompt
            for p in ("email address", "'s email", "and email", "customer email")
        ):
            fields.append("email")
        if len(fields) == 2:
            fields.append("city")
        return fields
