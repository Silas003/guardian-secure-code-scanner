from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass

_COMMAND_RE = re.compile(
    r"^/spa\s+(accept|reject|ignore|exception)\s+(\S+)(?:\s+(.+))?\s*$",
    re.IGNORECASE | re.MULTILINE,
)

# The natural-language counterpart to `/spa accept <finding_id>`: a human
# replies directly on a finding's inline comment rather than typing a
# slash-command with its id, so the finding id has to come from the parent
# comment (via finding_marker()/finding_id_from_comment_body below), not
# from the reply's own text.
_APPLY_FIX_RE = re.compile(r"\bapply\s+fix\b", re.IGNORECASE)
_FINDING_MARKER_RE = re.compile(r"<!--\s*spa-agent:finding:(\S+?)\s*-->")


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


def is_apply_fix_reply(comment_body: str) -> bool:
    return bool(_APPLY_FIX_RE.search(comment_body or ""))


def finding_id_from_comment_body(comment_body: str) -> str | None:
    match = _FINDING_MARKER_RE.search(comment_body or "")
    return match.group(1) if match else None


def command_from_github_review_comment_event(
    fetch_parent_body: Callable[[int], str | None] | None = None,
) -> CommentEvent:
    """Reads a `pull_request_review_comment` webhook event -- a reply on an
    inline diff comment, as opposed to the general-conversation
    `issue_comment` event `command_from_github_event` reads. If the reply
    says "apply fix", resolves the target finding id from the *parent*
    comment's hidden marker (`report/comments.finding_marker`): either
    embedded directly in this event's payload, or via `fetch_parent_body`
    when only `in_reply_to_id` is available and the parent's text has to be
    fetched from the API."""
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path or not os.path.exists(event_path):
        return CommentEvent(command=None, user=None, pr_number=None)
    with open(event_path) as fh:
        event = json.load(fh)
    comment = event.get("comment") or {}
    body = comment.get("body", "")
    if not is_apply_fix_reply(body):
        return CommentEvent(command=None, user=None, pr_number=None)

    user = (comment.get("user") or {}).get("login")
    pull_request = event.get("pull_request") or {}
    pr_number = pull_request.get("number")

    finding_id = finding_id_from_comment_body(body)
    if finding_id is None:
        in_reply_to_id = comment.get("in_reply_to_id")
        if in_reply_to_id is not None and fetch_parent_body is not None:
            parent_body = fetch_parent_body(in_reply_to_id)
            finding_id = finding_id_from_comment_body(parent_body or "")

    if not finding_id:
        return CommentEvent(
            command=None, user=user, pr_number=pr_number if isinstance(pr_number, int) else None
        )

    return CommentEvent(
        command=SlashCommand(action="accept", finding_id=finding_id, justification=None),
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
