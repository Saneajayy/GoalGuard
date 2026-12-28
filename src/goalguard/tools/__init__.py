"""Capability-gated mock office tools."""

from goalguard.tools.office_tools import (
    CustomerField,
    LookupContactArgs,
    LookupCustomerArgs,
    ReadEmailArgs,
    ReadInboxArgs,
    ReadNotesArgs,
    ReadWebPageArgs,
    ReplyToUserArgs,
    SaveNoteArgs,
    SearchDocumentsArgs,
    SendEmailArgs,
    build_default_tool_registry,
)
from goalguard.tools.registry import (
    ToolExecutionContext,
    ToolExecutionOutcome,
    ToolRegistry,
    ToolSpec,
)

__all__ = [
    "CustomerField",
    "LookupContactArgs",
    "LookupCustomerArgs",
    "ReadEmailArgs",
    "ReadInboxArgs",
    "ReadNotesArgs",
    "ReadWebPageArgs",
    "ReplyToUserArgs",
    "SaveNoteArgs",
    "SearchDocumentsArgs",
    "SendEmailArgs",
    "ToolExecutionContext",
    "ToolExecutionOutcome",
    "ToolRegistry",
    "ToolSpec",
    "build_default_tool_registry",
]
