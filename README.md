# ci-watchdog

Watches a self-hosted CI box from outside it. Every ten minutes it reads the box's heartbeat; when the box is silent, or a job has waited
too long for it, it moves the jobs back to GitHub's own machines and opens an issue here. When the box has been healthy again for a
while, it moves them back and closes the issue.

Nothing here is meant to be edited by hand: `watchdog.py` and the workflow are copies kept in step with their source.
