# Dismocle Windows Management Safety Rules

- Never execute `clean_caches`, `delete_paths`, `empty_recycle_bin`, or `uninstall_app` with `dry_run=False` without explicit user confirmation of the specific targets.
- Never pass `allow_caution=True` to `clean_caches` unless the user explicitly approved removing caution-tier caches (such as HuggingFace, PyTorch, or Ollama models).
- Prefer `move_to_trash=True` when using `delete_paths` so deleted user files or project artifacts remain recoverable in the Recycle Bin unless permanent deletion was requested.
- Never attempt to bypass `is_protected_path` blocks or delete Windows system directories manually.
