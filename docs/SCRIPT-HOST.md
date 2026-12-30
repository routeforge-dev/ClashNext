# Native cron host (F5.1)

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
- `script_error`: contains `attempted_minute` but no effects. `reason` is a
  fixed category: `timeout`, `size`, `execution`, `invalid_input`,
  `invalid_output` or `storage`. Unknown or missing categories are generic
  failures. Never display exception text, script input or an endpoint as a
  reason. The failed minute remains claimed, including after a timeout.
- `invalid_request`: the job inputs did not validate. A null C return indicates an
  invalid buffer or internal failure. Release every non-null result with `cn_json_free`.

The host owns user consent, job identity, clock, scheduling and effect delivery.
Serialize invocations per job and persist `attempted_minute` even on script error.
On success, persist the attempted minute together with approved storage writes
before handing any approved notices to the OS. Treat notification options as
untrusted data, not actions or URLs to open. The offline ABI offers no network, file,
process or notification callback. It does not auto-import scripts or provide
background wakeups. A crash before the host commits can cause a replay; the
entry point does not guarantee exactly-once delivery across crashes.

## Apple development and Android debug builds

The settings panel runs explicitly supplied local scripts only while active in
the foreground. Leaving the page or suspending the app stops the job. Its
storage and network permission are session-local. System notifications require
a separate opt-in and OS authorization. At most three notices are submitted per
successful tick, after writes commit. Release builds do not enable this panel.

## Optional HTTPS GET

By default the host calls the offline entry point above. For a job with an
explicit user grant, call `cn_script_cron_get_tick_json` with a separate URL
buffer (1–8192 UTF-8 bytes). Neither the script nor the input JSON selects this
permission. Invalid URLs return `invalid_policy` without running the script.

As with `cn script --allow-get`, only GET requests matching that exact canonical
HTTPS URL are accepted. Use a public IPv4 literal, default port 443, and an
explicit path. Do not include credentials. No custom headers, request bodies,
system proxy, or redirects are used. The response must be UTF-8 and at most
64 KiB. Requests share the invocation deadline. Denied or failed requests
report `HTTP unavailable` to the callback. Stopping drops pending effects; it
cannot retract a request already sent.
