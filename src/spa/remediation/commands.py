from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

_COMMAND_RE = re.compile(
    r"^/spa\s+(accept|reject|ignore|exception)\s+(\S+)(?:\s+(.+))?\s*$",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass(frozen=True)
class SlashCommand:
    action: str  # "accept" | "reject" | "ignore" | "exception"
    finding_id: str
    justification: str | None = None


def parse_command(comment_body: str) -> SlashCommand | None:
    """Parses a `/spa <action> <finding_id> [justification]` slash-command
    out of a PR/MR comment body (DESIGN.md §2.9, PRD.md FR11). Only the
    first matching command line is used; the rest of the comment is just
    human-readable context, not further instructions -- this is a narrow,
    structured trigger, not a free-form command channel reading arbitrary
    comment text as instructions."""
    match = _COMMAND_RE.search(comment_body or "")
    if not match:
        return None
    action, finding_id, rest = match.group(1).lower(), match.group(2), match.group(3)
    if action == "exception" and not rest:
        return None  # a justification is required to request an exception
    return SlashCommand(action=action, finding_id=finding_id, justification=rest)


@dataclass(frozen=True)
class CommentEvent:
    command: SlashCommand | None
    user: str | None
    pr_number: int | None


def command_from_github_event() -> CommentEvent:
    """Reads the real triggering `issue_comment` webhook payload GitHub
    Actions provides via GITHUB_EVENT_PATH -- this is what makes Accept/
    Reject/Ignore/Request-exception a real PR-comment trigger instead of
    assuming something else has already populated SPA_ACCEPT_* env vars."""
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path or not os.path.exists(event_path):
        return CommentEvent(command=None, user=None, pr_number=None)
    with open(event_path) as fh:
        event = json.load(fh)
    comment = event.get("comment") or {}
    body = comment.get("body", "")
    user = (comment.get("user") or {}).get("login")
    issue = event.get("issue") or {}
    pr_number = issue.get("number")
    return CommentEvent(
        command=parse_command(body),
        user=user,
        pr_number=pr_number if isinstance(pr_number, int) else None,
    )


def command_from_gitlab_event() -> CommentEvent:
    """GitLab, unlike GitHub, does not expose the triggering note's body/
    author as predefined CI variables for a note-triggered pipeline -- this
    is a platform constraint, not something client code can work around
    without a webhook-receiver that reads GitLab's Note Hook payload itself
    and sets SPA_ACCEPT_*/SPA_ACCEPTING_USER env vars before triggering the
    pipeline. Always returns an empty event; callers fall back to those env
    vars (see GitLabRemediationAdapter)."""
    return CommentEvent(command=None, user=None, pr_number=None)
