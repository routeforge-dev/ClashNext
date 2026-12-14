// bootstrap.js — one fresh QuickJS context per invocation.
//
// Before evaluating this file, bind globalThis.__input to a JSON string
// using the embedding API's string setter (not source interpolation),
// or to an equivalent plain data object in this context:
//   {store: {key: "value"}, request: {...}, response: {...}, argument: "..."}
// Evaluate the guest script, then call globalThis.__finish() from the host.
// Discard the invocation on an uncaught error. The host must separately
// enforce input size, CPU, memory and stack limits and restrict capabilities.
// This in-memory adapter is not a sandbox. Proxies can run traps during
// reflection. No store writes or notifications are delivered externally.

(() => {
  "use strict";

  // Capture intrinsics before guest code can replace them.
  const G = globalThis;
  const create = Object.create;
  const define = Object.defineProperty;
  const descriptor = Object.getOwnPropertyDescriptor;
  const proto = Object.getPrototypeOf;
  const setProto = Object.setPrototypeOf;
  const freeze = Object.freeze;
  const objectProto = Object.prototype;
  const arrayProto = Array.prototype;
  const owns = Function.call.bind(objectProto.hasOwnProperty);
  const keys = Reflect.ownKeys;
  const isArray = Array.isArray;
  const finite = Number.isFinite;
  const integer = Number.isInteger;
  const parse = JSON.parse;
  const stringify = JSON.stringify;
  const Failure = TypeError;

  // String and serialized-size limits count JS UTF-16 code units, not bytes.
  const MAX_INPUT = 524288;
  const MAX_OUTPUT = 524288;
  const MAX_DEPTH = 16;
  const MAX_NODES = 4096;
  const MAX_FIELDS = 1024;
  const MAX_TEXT = 65536;
  const MAX_TREE_TEXT = 262144;
  const MAX_KEY = 256;
  const MAX_WRITES = 256;
  const WRITE_BUDGET = 131072;
  const MAX_NOTICES = 32;
  const NOTICE_BUDGET = 65536;

  function fail(message) {
    throw new Failure(message);
  }

  function safeKey(k) {
    return typeof k === "string" && k.length <= MAX_KEY &&
      k !== "__proto__" && k !== "prototype" && k !== "constructor";
  }

  function storeKey(k) {
    return safeKey(k) && k.length !== 0;
  }

  function ownData(obj, k, enumerable = true) {
    const d = descriptor(obj, k);
    if (!d || !owns(d, "value") || (enumerable && !d.enumerable)) {
      fail("Expected an own data property");
    }
    return d.value;
  }

  function record(v) {
    return v !== null && typeof v === "object" && !isArray(v);
  }

  // Only plain JSON trees. No inherited values, accessors, sparse arrays,
  // extra array properties, symbols, functions, NaN or Infinity. Depth and
  // node limits also bound cyclic or repeatedly referenced input graphs.
  // Public arrays retain their methods. Private wire arrays have no inherited
  // toJSON hook; all copied object dictionaries have a null prototype.
  function copy(value, wire) {
    let nodes = 0;
    let units = 0;

    function charge(s) {
      units += s.length;
      if (s.length > MAX_TEXT || units > MAX_TREE_TEXT) {
        fail("Text limit exceeded");
      }
    }

    function visit(v, depth) {
      if (++nodes > MAX_NODES || depth > MAX_DEPTH) {
        fail("JSON tree limit exceeded");
      }
      if (v === null || typeof v === "boolean") return v;
      if (typeof v === "string") {
        charge(v);
        return v;
      }
      if (typeof v === "number" && finite(v)) return v;
      if (typeof v !== "object") fail("Expected a JSON value");

      const p = proto(v);
      if (isArray(v)) {
        if (p !== arrayProto && p !== null) fail("Invalid array prototype");
        const length = ownData(v, "length", false);
        if (!integer(length) || length < 0 || length > MAX_FIELDS ||
            keys(v).length !== length + 1) {
          fail("Invalid or oversized array");
        }
        const out = [];
        if (wire) setProto(out, null);
        for (let i = 0; i < length; i++) {
          out[i] = visit(ownData(v, i), depth + 1);
        }
        return out;
      }

      if (p !== objectProto && p !== null) fail("Expected a plain object");
      const names = keys(v);
      if (names.length > MAX_FIELDS) fail("Too many object properties");
      const out = create(null);
      for (let i = 0; i < names.length; i++) {
        const k = names[i];
        if (!safeKey(k)) fail("Invalid or reserved property name");
        charge(k);
        out[k] = visit(ownData(v, k), depth + 1);
      }
      return out;
    }

    return visit(value, 0);
  }

  function loadInput() {
    const raw = ownData(G, "__input", false);
    if (typeof raw === "string" && raw.length > MAX_INPUT) {
      fail("Input too large");
    }
    const data = copy(typeof raw === "string" ? parse(raw) : raw, false);
    if (!record(data)) fail("Expected an input object");
    if (descriptor(G, "__input").configurable) delete G.__input;
    return data;
  }

  const input = loadInput();
  const store = owns(input, "store") ? input.store : create(null);
  if (!record(store)) fail("Expected a store dictionary");
  const initialKeys = keys(store);
  for (let i = 0; i < initialKeys.length; i++) {
    const k = initialKeys[i];
    if (!storeKey(k) || typeof store[k] !== "string") {
      fail("Expected nonempty store keys and string values");
    }
  }

  const writes = create(null);
  const notifications = setProto([], null);
  let writeCount = 0;
  let writeUnits = 2;  // {}
  let noticeUnits = 2; // []
  let busy = false;
  let finished = null;

  function requireOpen() {
    if (finished !== null) fail("$done already called");
    if (busy) fail("Reentrant operation");
  }

  // read(key): latest string, including "", or null for missing/invalid keys.
  function read(k) {
    if (!storeKey(k)) return null;
    if (owns(writes, k)) return writes[k];
    return owns(store, k) ? store[k] : null;
  }

  // write(value, key): true on success; false on invalid arguments, exhausted
  // quota, reentrancy or completion. No coercion and no null-as-delete.
  // Each successful call, including an overwrite, consumes quota. The output
  // contains only the last accepted value for each touched key.
  function write(value, k) {
    if (finished !== null || busy || !storeKey(k) ||
        typeof value !== "string" || value.length > MAX_TEXT ||
        writeCount >= MAX_WRITES) {
      return false;
    }
    const cost = stringify(k).length + stringify(value).length + 2;
    if (writeUnits + cost > WRITE_BUDGET) return false;
    writeUnits += cost;
    writeCount++;
    writes[k] = value;
    return true;
  }

  // post(title, subtitle, body, options?): returns undefined. Omitted text
  // defaults to ""; options is a detached JSON value, default null.
  // Validation and quota errors throw without appending a notification.
  function post(title = "", subtitle = "", body = "", options = null) {
    requireOpen();
    if (notifications.length >= MAX_NOTICES) fail("Notification count limit");
    if (typeof title !== "string" || typeof subtitle !== "string" ||
        typeof body !== "string" ||
        title.length + subtitle.length + body.length > NOTICE_BUDGET) {
      fail("Invalid notification text");
    }

    busy = true;
    try {
      const n = create(null);
      n.title = title;
      n.subtitle = subtitle;
      n.body = body;
      n.options = copy(options, true);
      const cost = stringify(n).length + (notifications.length ? 1 : 0);
      if (noticeUnits + cost > NOTICE_BUDGET) fail("Notification size limit");
      noticeUnits += cost;
      notifications[notifications.length] = n;
    } finally {
      busy = false;
    }
  }

  // A successful $done seals exactly one snapshot and returns undefined.
  // $done() / $done(undefined) produce {}; $done(null) preserves JSON null.
  // A rejected result does not seal the invocation. A second success attempt
  // throws and never replaces the original snapshot.
  function done(result = create(null)) {
    requireOpen();
    busy = true;
    try {
      const envelope = create(null);
      envelope.result = copy(result, true);
      envelope.writes = writes;
      envelope.notifications = notifications;
      const json = stringify(envelope);
      if (json.length > MAX_OUTPUT) fail("Output too large");
      finished = json;
    } finally {
      busy = false;
    }
  }

  function finish() {
    if (finished === null) fail("Script did not call $done");
    return finished;
  }

  function expose(name, value, writable = false) {
    define(G, name, {
      value,
      writable,
      configurable: false,
      enumerable: true
    });
  }

  const persistentStore = create(null);
  persistentStore.read = read;
  persistentStore.write = write;
  const notification = create(null);
  notification.post = post;

  const send = G.__send;
  delete G.__send;
  const client = create(null);
  let calls = 0;
  for (const method of ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]) {
    client[method.toLowerCase()] = (options, callback) => {
      requireOpen();
      if (typeof callback !== "function" || ++calls > 8) fail("Invalid HTTP invocation");
      let reply;
      busy = true;
      try {
        const req = typeof options === "string" ? create(null) : copy(options, true);
        if (typeof options === "string") req.url = options;
        if (!record(req) || typeof req.url !== "string" || !req.url.length || req.url.length > 8192)
          fail("Invalid request");
        req.method = method;
        const raw = send && send(stringify(req));
        if (raw) reply = copy(parse(raw), false);
      } finally {
        busy = false;
      }
      if (!record(reply) || !integer(reply.status) || reply.status < 100 || reply.status > 599)
        callback("HTTP unavailable", null, null);
      else callback(null, reply, reply.body);
    };
  }
  expose("$httpClient", freeze(client));
  expose("$script", freeze({type: input.event}));

  // Missing public inputs are undefined. Explicit null is preserved.
  // These exposed values are copies, detached from the input data.
  expose("$request", input.request, true);
  expose("$response", input.response, true);
  expose("$argument", input.argument, true);
  expose("$persistentStore", freeze(persistentStore));
  expose("$notification", freeze(notification));
  expose("$done", done);
  expose("__finish", finish);
})();
