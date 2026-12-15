# Offline native cron host (F5.1)

`cn_script_cron_tick_json` is available when `cn-ffi` is built with
`native_scripts` and the C consumer defines `CN_ENABLE_NATIVE_SCRIPTS`.
This feature is off by default. It does not enable scripts in any shipping app.

Provide explicitly selected local UTF-8 script bytes and bounded UTF-8 JSON:

```json
{"schedule":"15 12 * * *","now":"2026-12-15T12:15:01+08:00","last_attempt":null,"input":{"store":{"key":"before"}}}
```

`now` is the host's current time with an explicit UTC offset. The five-field
schedule matches local time; deduplication compares absolute Unix minutes.
There is no catch-up. Use `last_attempt` from the same job, not from a different
profile or script. The call is blocking: call it from a worker, not the UI thread.

- `not_due` or `already_attempted`: no script ran.
- `completed`: contains `attempted_minute` and staged `effects` with `result`,
  `writes`, and `notifications`.
- `script_error`: contains `attempted_minute` but no effects.
- `invalid_request`: the job inputs did not validate. A null C return indicates an
  invalid buffer or internal failure. Release every non-null result with `cn_json_free`.

The host owns user consent, job identity, clock, scheduling and effect delivery.
Serialize invocations per job and persist `attempted_minute` even on script error.
On success, persist the attempted minute together with approved storage writes
before handing any approved notices to the OS. Treat notification options as
untrusted data, not actions or URLs to open. The ABI offers no network, file,
process or notification callback. It does not auto-import scripts or provide
background wakeups. A crash before the host commits can cause a replay; the
entry point does not guarantee exactly-once delivery across crashes.

## Apple development builds

The Rust and Apple CI workflow builds the opt-in Apple settings surface. Use
explicitly supplied script text and a five-field schedule. Execution is limited
to the active settings page; it does not continue in the background. State is
session-local and is not restored after the app exits. Notification delivery
requires a separate user choice and system authorization. Release builds do not
enable this experiment.
