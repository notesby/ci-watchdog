"""The CI watchdog (plan 7.3). These files go in a separate PUBLIC repository (runner/README.md, step 7), where the workflow
runs on GitHub's machines for nothing. It watches the box from outside, because a dead box cannot switch itself off.

Every 10 minutes, for each watched repository, it asks:
  * is the box alive?  The controller sets the repository variable CI_BOX_HEARTBEAT every 5 minutes; older than 15 minutes means no.
  * does the box serve nothing?  Jobs for the box's label have waited over 20 minutes, none of the box's jobs is running, and none has
    started or finished for 20 minutes: yes, at once. A busy box always has jobs running, so a long queue on a working box never counts.
  * does a job wait too long?  A queued job that asks for the box's label and has waited over two hours and ten minutes means yes.
    That is the box's own limit (long_wait_seconds, two hours on this box by its owner's decision of 27 Nov 2026: a queue on
    the box is preferred to GitHub's machines) plus one round of this watchdog, so the box's own rule acts first and the watchdog
    only when the box did not. It was 30 minutes while GitHub ran this every hour or two; started every ten minutes from the
    cluster, 30 minutes moved CI off a healthy, busy box within the hour (27 Nov 2026, 23:30 UTC).
If any of these is wrong it opens an issue (the owner's notification) and deletes the repository's CI_RUNS_ON, so new jobs run on GitHub's
machines. It puts the variable back after the box has been healthy for 30 minutes, and never flips more than once an hour.
It restores only a variable it deleted itself, so it never fights the controller's own overflow rule.

Credentials: a GitHub App of its own (Actions: read, Variables: read and write on the watched repositories; Issues: write and
Variables: write on this repository, for its notes). No Administration permission, no runner access. The key comes in as an
environment variable of the workflow step, is written to a mode-0600 file, and is signed with `openssl`; nothing is printed.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

HEARTBEAT = "CI_BOX_HEARTBEAT"
DISABLED = "CI_BOX_DISABLED"            # the owner's off switch: while it exists on a repository, nothing is restored there
STATE_VARIABLE = "WATCHDOG_STATE"
HEARTBEAT_MAX_AGE = 15 * 60
WAIT_MAX = 2 * 60 * 60 + 10 * 60          # the box's long_wait_seconds (7200) plus one round of this watchdog (600): never before the box's own rule
HEALTHY_FOR = 30 * 60
FLIP_MIN = 60 * 60                      # the limit applies to RESTORING only; moving CI to GitHub's machines is never limited
LOG_ONLY_NOTE_DAYS = 4
RELEASE_VARIABLE = "CI_RUNS_ON_IMAGES"          # sends the release's image builds to the box; the box's own lane is switched off by deleting it
RELEASE_AWARE = "CI_WATCHDOG_RELEASE_AWARE"     # set on every run: the route to the box exists only while a watchdog that knows the lane runs
RELEASE_STUCK = 20 * 60                         # release jobs queued this long with none running: the lane is stuck
STALL_WAIT = 20 * 60                            # jobs waiting this long for the box, with none of the box's jobs running, may mean it serves nothing
STALL_IDLE = 20 * 60                            # none of the box's jobs started or finished for this long: with the wait above, the box serves nothing


@dataclass
class Watched:
    repo: str            # "owner/repo"
    label: str           # the box's label for this repository: fw-ci or app-ci (also its name in the public issue texts)
    variables: dict = field(default_factory=dict)   # name -> value to restore: CI_RUNS_ON and, where a required check has its own, CI_RUNS_ON_ATTACK
    release_label: str = ""     # the box's label for the release lane (fw-release); empty: this repository has none


@dataclass
class Observed:
    heartbeat_age: float | None     # seconds; None when the variable does not exist
    max_wait: float                 # seconds the longest-waiting queued self-hosted job has waited (0: none waits)
    existing: set = field(default_factory=set)      # which of the watched variables exist now
    disabled: bool = False          # the owner's off switch exists
    mode: str = ""                  # the egress mode the box reports in its heartbeat ("enforce", "log-only", "")
    log_only_days: float = 0.0
    host_out: int | None = 0        # lines the box counted of a VM's user sending from the host (None: "unknown", or the box does not say)
    release_wait: float = 0.0       # seconds the longest-waiting queued release job has waited
    release_running: int = 0        # release jobs in progress
    release_refused: bool = False   # the heartbeat says the box refused a release job of a run it had confirmed (a re-run), or one that can never be served
    release_foreign: int = 0        # the heartbeat's count of queued or killed jobs that are not a release's
    release_idle: float = 1e9       # seconds since a release job last started or finished (a huge number: none seen)
    running: int = 1                # the box's own (not release) jobs in progress; the default says "busy", so a caller that does not know never trips the stall rule
    idle: float = 0.0               # seconds since one of the box's own jobs last started or finished (1e9: none seen); the default says "just now"


@dataclass
class RepoState:
    we_deleted: list = field(default_factory=list)  # the variables we deleted (the only ones we may restore)
    last_flip: float = 0.0
    healthy_since: float = 0.0      # 0: not healthy now
    issue: int = 0                  # the open issue's number, 0 when none
    noted_log_only: bool = False
    noted_breakout: bool = False    # a note for the present non-zero count was opened (only a count of 0 lets a new one be opened)
    release_issue: int = 0          # the open issue about the release lane, 0 when none
    release_healthy_since: float = 0.0


@dataclass
class Action:
    kind: str       # open_issue, note_issue, note_breakout, delete_variable, restore_variable, comment_issue, close_issue, set_marker,
    #                 open_release_issue, close_release_issue
    text: str = ""  # the text, or the variable's name


def problems_of(obs: Observed) -> list[str]:
    out = []
    if obs.heartbeat_age is None:
        out.append(f"the box has never reported ({HEARTBEAT} does not exist)")
    elif obs.heartbeat_age > HEARTBEAT_MAX_AGE:
        out.append(f"the box has not reported for {int(obs.heartbeat_age // 60)} minutes")
    if obs.max_wait > WAIT_MAX:
        out.append(f"a job has waited {int(obs.max_wait // 60)} minutes for the box")
    # A box that is alive but serves nothing: jobs wait, none of its jobs runs, and none started or finished for 20 minutes. A busy box
    # with a long queue always has jobs running, so this never moves a queue off a working box; a gap between two jobs is shorter.
    if obs.max_wait > STALL_WAIT and obs.running == 0 and obs.idle > STALL_IDLE:
        said = "has run nothing lately" if obs.idle >= 1e9 else f"has run nothing for {int(obs.idle // 60)} minutes"
        out.append(f"jobs are waiting ({int(obs.max_wait // 60)} minutes) and the box {said}")
    return out


def release_problems(w: Watched, obs: Observed) -> list[str]:
    """What is wrong with the release lane alone (the rest of the box being fine). Empty for a repository with no release label."""
    if not w.release_label:
        return []
    out = []
    if obs.release_refused:
        out.append("the box refused a release job that it cannot serve")
    # Stuck is: a release job queued over 20 minutes, none running, AND nothing started or finished for 20 minutes. The serial jobs of a
    # long release leave a gap of a minute or two between one job and the next, in which none runs: that is not stuck.
    if obs.release_wait > RELEASE_STUCK and obs.release_running == 0 and obs.release_idle > RELEASE_STUCK:
        out.append(f"release jobs have waited {int(obs.release_wait // 60)} minutes and none is running")
    return out


def release_issue_text(w: Watched, problems: list[str], obs: Observed) -> str:
    """Public text: the label, whether a foreign job is queued, where to look and the one command. No repository is named."""
    foreign = ("A foreign job is queued for the label: cancel it." if obs.release_foreign > 0
               else "No foreign job is queued for the label.")
    return (f"CI box ({w.release_label}): {'; '.join(problems)}. Release builds go to GitHub's machines until the lane has been healthy for "
            f"30 minutes. {foreign} The reason is in the box's journal (the lines that start with release_). A run that went to the box is "
            f"never re-run with \"Re-run failed jobs\" or gh run rerun: cancel it and start it again hosted with: "
            f"gh run cancel <run id> -R <repository> && gh workflow run images.yml -R <repository> --ref master -f tag=<tag> -f hosted=true")


def decide(w: Watched, st: RepoState, obs: Observed, now: float) -> tuple[RepoState, list[Action]]:
    """What to do now, and the new state. Pure: no clock, no network.

    Moving to GitHub's machines (deleting the variables) happens at once, whenever the box looks wrong, however recently anything
    changed. Moving back is slow on purpose: 30 minutes of health, an hour since the last change, and never while the owner's off
    switch exists or for a variable somebody else deleted."""
    st = RepoState(**{**st.__dict__, "we_deleted": list(st.we_deleted)})
    actions: list[Action] = []
    if w.release_label:
        actions.append(Action("set_marker", str(int(now))))
    if obs.disabled:
        st.we_deleted = []                  # the owner switched the box off: we restore nothing, and forget what we deleted
    if obs.mode == "log-only" and obs.log_only_days > LOG_ONLY_NOTE_DAYS and not st.noted_log_only:
        actions.append(Action("note_issue", f"CI box ({w.label}): the egress allow-list has been in log-only mode for "
                                            f"{int(obs.log_only_days)} days. Run `ci-egress-mode set enforce` on the box."))
        st.noted_log_only = True
    if obs.mode == "enforce":
        st.noted_log_only = False
    # Only the serious number (a VM's user sending from the box) is said, and only as a number: this repository is public. "unknown"
    # changes nothing: it neither opens a note nor ends the episode of one.
    breakout_note = None
    if obs.host_out is not None:
        if obs.host_out == 0:
            st.noted_breakout = False
        elif not st.noted_breakout:
            breakout_note = Action("note_breakout", f"CI box ({w.label}): the box reports {obs.host_out} signs of a VM reaching for the "
                                                    f"host since its last daily report. Read the box's daily report and switch the box off until it is understood.")
            st.noted_breakout = True
    problems = problems_of(obs)
    rel_problems = release_problems(w, obs)
    if problems:
        st.healthy_since = 0.0
        # First move the jobs to GitHub's machines, then tell: an issue that cannot be opened must never keep CI on a dead box.
        gone = [name for name in w.variables if name in obs.existing]
        for name in gone:
            actions.append(Action("delete_variable", name))
        if gone:
            st.we_deleted = sorted(set(st.we_deleted) | set(gone))
            st.last_flip = now
        if not st.issue:
            actions.append(Action("open_issue", f"CI box ({w.label}): {'; '.join(problems)}. This repository runs its CI on GitHub's "
                                                f"machines until the box has been healthy for 30 minutes."))
        if breakout_note:
            actions.append(breakout_note)
        return st, actions
    if breakout_note:
        actions.append(breakout_note)
    if not st.healthy_since:
        st.healthy_since = now
    healthy_for = now - st.healthy_since
    if rel_problems:
        # Only the release lane is wrong: switch it, and nothing else, back to GitHub's machines at once.
        st.release_healthy_since = 0.0
        if RELEASE_VARIABLE in w.variables and RELEASE_VARIABLE in obs.existing:
            actions.append(Action("delete_variable", RELEASE_VARIABLE))
            st.we_deleted = sorted(set(st.we_deleted) | {RELEASE_VARIABLE})
            st.last_flip = now
        if not st.release_issue:
            actions.append(Action("open_release_issue", release_issue_text(w, rel_problems, obs)))
    else:
        st.release_healthy_since = st.release_healthy_since or now
    release_ok = now - st.release_healthy_since >= HEALTHY_FOR if st.release_healthy_since else False
    if st.we_deleted and healthy_for >= HEALTHY_FOR and now - st.last_flip >= FLIP_MIN:
        for name in list(st.we_deleted):
            if name == RELEASE_VARIABLE and not release_ok:
                continue                                    # the release lane is not healthy yet: it stays off
            if name not in obs.existing and name in w.variables:
                actions.append(Action("restore_variable", name))
            st.we_deleted.remove(name)
            st.last_flip = now
        if st.issue and not st.we_deleted:
            actions.append(Action("comment_issue", "The box has been healthy for 30 minutes: CI is back on it."))
            actions.append(Action("close_issue"))
            st.issue = 0
    elif not st.we_deleted and st.issue and healthy_for >= HEALTHY_FOR:
        # The problem passed without our touching anything (a short wait), or the owner took over: close the note.
        actions.append(Action("comment_issue", "Healthy again for 30 minutes. Closing."))
        actions.append(Action("close_issue"))
        st.issue = 0
    if st.release_issue and not rel_problems and release_ok and RELEASE_VARIABLE not in st.we_deleted:
        actions.append(Action("close_release_issue", "The release lane has been healthy for 30 minutes: release builds can use the box again."))
        st.release_issue = 0
    return st, actions


class Api(Protocol):
    def observe(self, w: Watched, now: float) -> Observed: ...
    def delete_variable(self, repo: str, name: str) -> None: ...
    def set_variable(self, repo: str, name: str, value: str) -> None: ...
    def open_issue(self, title: str, body: str) -> int: ...
    def comment_issue(self, number: int, body: str) -> None: ...
    def close_issue(self, number: int) -> None: ...
    def load_state(self) -> dict: ...
    def save_state(self, state: dict) -> None: ...


def run(api: Api, watched: list[Watched], now: float) -> dict[str, list[Action]]:
    """One pass over every watched repository. An error on one repository does not stop the others (it is raised at the end)."""
    state = api.load_state()
    done: dict[str, list[Action]] = {}
    errors: list[str] = []
    deleted: list[str] = []         # "label: variable" of what this pass really deleted, for the line said when the state cannot be saved
    for w in watched:
        st = RepoState(**state.get(w.repo, {}))
        try:
            obs = api.observe(w, now)
        except Exception as err:  # noqa: BLE001 - not being able to look at a repository is itself a reason to say so
            errors.append(f"{w.repo}: could not observe ({type(err).__name__})")
            continue
        new, actions = decide(w, st, obs, now)
        # Each action on its own: one that fails (an issue that cannot be opened) does not stop the ones after it or the other
        # repository. What decide() planned is what is remembered, so a variable this pass deleted is known for the restore.
        restore_failed = False
        for a in actions:
            if restore_failed and a.kind in ("comment_issue", "close_issue"):
                new.issue = st.issue                    # CI is not back on the box yet: the issue stays open, and nothing says it is
                continue
            try:
                if a.kind == "open_issue":
                    new.issue = api.open_issue(f"CI box ({w.label})", a.text)
                elif a.kind == "set_marker":
                    api.set_variable(w.repo, RELEASE_AWARE, a.text)
                elif a.kind == "open_release_issue":
                    new.release_issue = api.open_issue(f"CI box ({w.release_label})", a.text)
                elif a.kind == "close_release_issue":
                    api.comment_issue(st.release_issue or new.release_issue, a.text)
                    api.close_issue(st.release_issue or new.release_issue)
                elif a.kind == "note_issue":
                    api.open_issue(f"CI box ({w.label}): log-only", a.text)
                elif a.kind == "note_breakout":
                    api.open_issue(f"CI box ({w.label}): signs of a break-out", a.text)
                elif a.kind == "delete_variable":
                    api.delete_variable(w.repo, a.text)
                elif a.kind == "restore_variable":
                    api.set_variable(w.repo, a.text, w.variables[a.text])
                elif a.kind == "comment_issue":
                    api.comment_issue(st.issue or new.issue, a.text)
                elif a.kind == "close_issue":
                    api.close_issue(st.issue or new.issue)
            except Exception as err:  # noqa: BLE001 - said at the end; the pass goes on
                errors.append(f"{w.repo}: {a.kind} failed ({type(err).__name__})")
                if a.kind == "delete_variable":         # not deleted after all: do not claim it, so it is tried again next pass
                    new.we_deleted = [n for n in new.we_deleted if n != a.text or n in st.we_deleted]
                elif a.kind == "restore_variable":      # not restored after all: still ours to put back (decide() had let go of it)
                    new.we_deleted = sorted(set(new.we_deleted) | {a.text})
                    restore_failed = True
                elif a.kind == "note_breakout":         # not opened after all: try again on the next pass
                    new.noted_breakout = st.noted_breakout
                elif a.kind == "close_issue":           # still open: remember its number, so it is closed on a later pass
                    new.issue = st.issue
                elif a.kind == "close_release_issue":
                    new.release_issue = st.release_issue
            else:
                if a.kind == "delete_variable":
                    deleted.append(f"{w.label}: {a.text}")
        state[w.repo] = new.__dict__
        done[w.repo] = actions
    try:
        api.save_state(state)
    except Exception as err:  # noqa: BLE001
        errors.append(f"the state could not be saved ({type(err).__name__}), so what this pass deleted will not be put back by itself"
                      + (f": {', '.join(deleted)}" if deleted else ""))
    if errors:
        raise RuntimeError("; ".join(errors))
    return done


# ---- the real GitHub side (not exercised by the tests: it needs the network) -----------------------------------------------

def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class GitHub:
    def __init__(self, app_id: str, installation_id: str, key_pem: str, own_repo: str):
        self.app_id, self.installation_id, self.own_repo = app_id, installation_id, own_repo
        fd, self.key_path = tempfile.mkstemp(prefix="wd-key-")
        os.write(fd, key_pem.encode())
        os.close(fd)
        os.chmod(self.key_path, 0o600)
        self._token = ""

    def _req(self, method: str, path: str, payload: dict | None = None, token: str | None = None, ok=(200, 201, 204)):
        headers = {"Authorization": f"Bearer {token or self._token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ci-watchdog"}
        req = urllib.request.Request("https://api.github.com" + path, method=method, headers=headers,
                                     data=json.dumps(payload).encode() if payload is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
                raw, status = resp.read(), resp.status
        except urllib.error.HTTPError as err:
            raw, status = err.read(), err.code
        if status not in ok:
            raise RuntimeError(f"{method} {path.split('?')[0]}: status {status}")     # never the body
        return json.loads(raw) if raw else {}

    def login(self) -> None:
        now = int(time.time())
        head = _b64(b'{"alg":"RS256","typ":"JWT"}')
        claims = _b64(json.dumps({"iat": now - 60, "exp": now + 540, "iss": self.app_id}).encode())
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key_path], input=f"{head}.{claims}".encode(),
                             capture_output=True, env={"PATH": "/usr/bin:/bin"}, check=True).stdout
        jwt = f"{head}.{claims}.{_b64(sig)}"
        self._token = self._req("POST", f"/app/installations/{self.installation_id}/access_tokens", token=jwt)["token"]
        os.unlink(self.key_path)

    def observe(self, w: Watched, now: float) -> Observed:
        import re
        try:
            hb = self._req("GET", f"/repos/{w.repo}/actions/variables/{HEARTBEAT}")
            age = now - datetime.fromisoformat(hb["updated_at"].replace("Z", "+00:00")).timestamp()
            mode = (re.search(r"mode=([a-z-]+)", hb.get("value", "")) or [None, ""])[1]
            since = int((re.search(r"since=(\d+)", hb.get("value", "")) or [None, "0"])[1])
            found = re.search(r"host_out=(\d+)", hb.get("value", ""))
            signs = int(found[1]) if found else None
            refused = re.search(r"release_refused=1\b", hb.get("value", "")) is not None
            foreign = int((re.search(r"release_foreign=(\d+)", hb.get("value", "")) or [None, "0"])[1])
        except RuntimeError:
            age, mode, since, signs, refused, foreign = None, "", 0, None, False, 0
        existing = set()
        for name in list(w.variables) + [DISABLED]:
            try:
                self._req("GET", f"/repos/{w.repo}/actions/variables/{name}")
                existing.add(name)
            except RuntimeError:
                pass
        max_wait, release_wait, release_running, last_activity = 0.0, 0.0, 0, 0.0
        running, box_activity = 0, 0.0
        for state in ("queued", "in_progress"):
            for run in self._req("GET", f"/repos/{w.repo}/actions/runs?status={state}&per_page=50").get("workflow_runs", []):
                for job in self._req("GET", f"/repos/{w.repo}/actions/runs/{run['id']}/jobs?filter=latest&per_page=100").get("jobs", []):
                    # Any queued job that asks for a self-hosted runner counts, not only one with the box's exact label: a mistyped
                    # label in the variable would otherwise hang the required checks and be seen by nobody.
                    labels = job.get("labels", [])
                    if w.release_label and w.release_label in labels:
                        # The release lane's jobs wait in waves and are judged on their own (release_problems), not by the 10-minute rule.
                        # A queued job's started_at (GitHub may fill it at queue time) is not activity; a finished job's end is.
                        keys = {"in_progress": ("started_at",), "completed": ("started_at", "completed_at")}.get(job.get("status"), ())
                        for key in keys:
                            if job.get(key):
                                last_activity = max(last_activity, datetime.fromisoformat(job[key].replace("Z", "+00:00")).timestamp())
                        if job.get("status") == "in_progress":
                            release_running += 1
                        elif job.get("status") == "queued":
                            waited = now - datetime.fromisoformat(job["created_at"].replace("Z", "+00:00")).timestamp()
                            release_wait = max(release_wait, waited)
                    elif "self-hosted" in labels:
                        # The box's own jobs: what runs or ran counts as activity (as for the release lane), a queued job's wait as before.
                        keys = {"in_progress": ("started_at",), "completed": ("started_at", "completed_at")}.get(job.get("status"), ())
                        for key in keys:
                            if job.get(key):
                                box_activity = max(box_activity, datetime.fromisoformat(job[key].replace("Z", "+00:00")).timestamp())
                        if job.get("status") == "in_progress":
                            running += 1
                        elif job.get("status") == "queued":
                            waited = now - datetime.fromisoformat(job["created_at"].replace("Z", "+00:00")).timestamp()
                            max_wait = max(max_wait, waited)
        days = (now - since) / 86400 if since and mode == "log-only" else 0.0
        return Observed(age, max_wait, existing - {DISABLED}, DISABLED in existing, mode, days, signs, release_wait, release_running,
                        refused, foreign, now - last_activity if last_activity else 1e9,
                        running=running, idle=now - box_activity if box_activity else 1e9)

    def delete_variable(self, repo: str, name: str) -> None:
        self._req("DELETE", f"/repos/{repo}/actions/variables/{name}", ok=(200, 204, 404))

    def set_variable(self, repo: str, name: str, value: str) -> None:
        try:
            self._req("PATCH", f"/repos/{repo}/actions/variables/{name}", {"name": name, "value": value})
        except RuntimeError:
            self._req("POST", f"/repos/{repo}/actions/variables", {"name": name, "value": value})

    def open_issue(self, title: str, body: str) -> int:
        return int(self._req("POST", f"/repos/{self.own_repo}/issues", {"title": title, "body": body})["number"])

    def comment_issue(self, number: int, body: str) -> None:
        self._req("POST", f"/repos/{self.own_repo}/issues/{number}/comments", {"body": body})

    def close_issue(self, number: int) -> None:
        self._req("PATCH", f"/repos/{self.own_repo}/issues/{number}", {"state": "closed"})

    def load_state(self) -> dict:
        try:
            return json.loads(self._req("GET", f"/repos/{self.own_repo}/actions/variables/{STATE_VARIABLE}")["value"])
        except (RuntimeError, ValueError, KeyError):
            return {}

    def save_state(self, state: dict) -> None:
        self.set_variable(self.own_repo, STATE_VARIABLE, json.dumps(state))


class ConfigError(ValueError):
    """The list of watched repositories cannot be used. Its message never holds the list's text."""


def load_watched(env: dict[str, str], folder: str = ".") -> list[Watched]:
    """The repositories to watch. In the public watchdog repository the list is the repository SECRET `WATCHDOG_WATCHED` (the JSON of
    watchdog-config.example.json on one line), so the names of the private repositories are in no committed file and GitHub stars
    them in the run log (a repository VARIABLE would be printed there in clear with the step's environment). Without it, the file
    watchdog-config.json (a private copy of the watchdog may keep it); `WATCHDOG_CONFIG` names another file. A list that is missing,
    unreadable or empty stops the run: a watchdog that watches nothing must not look healthy."""
    text = (env.get("WATCHDOG_WATCHED") or "").strip()
    source = "the secret WATCHDOG_WATCHED"
    if not text:
        path = os.path.join(folder, env.get("WATCHDOG_CONFIG") or "watchdog-config.json")
        source = "the file " + os.path.basename(path)
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            raise ConfigError("no list of repositories to watch: set the repository secret WATCHDOG_WATCHED (runner/README.md, step 7)") from None
    try:
        watched = [Watched(**w) for w in json.loads(text)["watched"]]
    except (ValueError, KeyError, TypeError):
        raise ConfigError(f"{source} is not the JSON this expects ({{\"watched\": [{{\"repo\", \"label\", \"variables\"}}]}})") from None
    def usable(w: Watched) -> bool:
        return (isinstance(w.repo, str) and "/" in w.repo and isinstance(w.label, str) and bool(w.label.strip())
                and isinstance(w.variables, dict) and bool(w.variables)
                and all(isinstance(k, str) and isinstance(v, str) for k, v in w.variables.items()) and isinstance(w.release_label, str))
    if not watched or not all(usable(w) for w in watched):
        raise ConfigError(f"{source} names no repository to watch, or one without an owner/name, a label or the variables to delete")
    return watched


def public_text(text: str, watched: list[Watched]) -> str:
    """`text` as it may be printed into this repository's PUBLIC run log: each watched repository's name becomes its label."""
    for w in sorted(watched, key=lambda w: -len(w.repo)):
        text = text.replace(w.repo, f"<{w.label}>").replace(w.repo.split("/", 1)[-1], f"<{w.label}>")
    return text


def watching_line(watched: list[Watched]) -> str:
    """One line for the PUBLIC run log: each watched repository by its label, with the names of the variables it deletes and restores
    (names only: never a repository's name nor a variable's value)."""
    return "; ".join(f"watching {w.label}: {', '.join(sorted(w.variables))}" for w in watched)


def main() -> int:
    watched: list[Watched] = []
    try:
        watched = load_watched(dict(os.environ))
        try:
            print(watching_line(watched))   # what this run watches, by label only: the owner's proof that the list was updated
        except Exception:  # noqa: BLE001 - a line that cannot be printed must never stop the deletes; its text is not repeated
            pass
        api = GitHub(os.environ["WATCHDOG_APP_ID"], os.environ["WATCHDOG_INSTALLATION_ID"], os.environ["WATCHDOG_APP_KEY"],
                     os.environ["GITHUB_REPOSITORY"])
        api.login()
        run(api, watched, time.time())
    except Exception as err:  # noqa: BLE001 - the log of a public repository gets one line, never a traceback with a private name in it
        try:
            said = public_text(str(err), watched)
        except Exception:  # noqa: BLE001 - even the redaction failing prints no more than the kind of error
            said = "(no more can be said here)"
        print(f"watchdog failed: {type(err).__name__}: {said}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
