# beta_package_analysis
Stdlib-only APK/WXAPKG artifact parser. `parse_artifact(path, options)` returns a JSON-serialisable summary. ZIP entries are bounded and path traversal names skipped; no code execution or network access.

CLI worker: `python -m beta_package_analysis.worker` reads JSON lines (`{"path":"x.apk"}`).
