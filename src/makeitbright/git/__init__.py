"""Git mirror acquisition: safe paths, clone/update, integrity checks.

- `git.safety`: safe mirror/temp paths, sanitized subprocess environment.
- `git.mirror`: the git subprocess wrapper, clone/update.
- `git.acquisition`: integrity verification + the `acquire` stage orchestrator.
"""
