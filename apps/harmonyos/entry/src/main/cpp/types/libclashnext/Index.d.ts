export const inspect: (profile: ArrayBuffer) => string;
export const selectionPreview: (profile: ArrayBuffer, selections: ArrayBuffer) => string;
/** UTF-8 flat settings JSON. The result contains the full private runtime configuration. */
export const runtimeProfile: (profile: ArrayBuffer, settings: ArrayBuffer) => string;
/** Candidate values, origins and revisions only; neither applies nor returns the profile. */
export const settingsProfile: (profile: ArrayBuffer, settings: ArrayBuffer) => string;
/** Blocking, taskpool only. Request contains session credentials. */
export const syncProfile: (directory: string, request: ArrayBuffer) => string;
/** Taskpool only. Memory-only HTTPS exchange, no profile directory or checkpoint. */
export const syncPreferences: (request: ArrayBuffer) => string;
/** Taskpool only. Returns authenticated portable YAML on restore, CNS1 ciphertext otherwise. */
export const profileBackup: (restore: boolean, input: ArrayBuffer, password: ArrayBuffer) => ArrayBuffer;
/** Taskpool only. Selected sparse UTF-8 overrides or a typed CNS1 preferences file. */
export const preferencesBackup: (restore: boolean, input: ArrayBuffer, selection: ArrayBuffer, password: ArrayBuffer) => ArrayBuffer;
/** Borrow a regular file descriptor for a single read; no path is opened. */
export const documentIdentity: (fd: number) => string;
/** Private application settings only. Never pass a document URI or provider path. */
export const settingsFolder: (directory: string) => string;
export const publishPreferences: (directory: string, identity: string, settings: ArrayBuffer, restoreMissing: boolean) => void;
/** Local certificate metadata only. Blocking, taskpool only. */
export const manageCa: (directory: string, request: ArrayBuffer) => string;
/** Empty expected creates only; an update requires the opened document's SHA-256. */
export const saveProfile: (directory: string, profile: ArrayBuffer, expected: string) => string;
/** Empty expected previews only. A confirmed render contains private profile text. */
export const moduleLibrary: (directory: string, profile: ArrayBuffer, operation: ArrayBuffer, expected: string) => string;
/** Blocking, taskpool only. Both preview and confirmation download the module. */
export const moduleRemote: (directory: string, profile: ArrayBuffer, operation: ArrayBuffer, expected: string) => string;
/** Taskpool only. Empty expected previews; the confirmed document contains credentials. */
export const nodeList: (request: ArrayBuffer, expected: string) => string;
/** Offline template or full profile review. Only a matching private revision can render. */
export const subArtifact: (request: ArrayBuffer, expected: string) => string;
export const profileConversion: (request: ArrayBuffer, expected: string) => string;
/** Exclusively create a single file in a borrowed picker directory, never replace. */
export const publishNodes: (directory: number, name: string, document: ArrayBuffer) => void;
export const diff: (before: ArrayBuffer, after: ArrayBuffer) => string;
export const fields: (draft: ArrayBuffer, offset: number) => string;
export const patch: (draft: ArrayBuffer, key: ArrayBuffer, value: ArrayBuffer) => string;
/** Shared teaching sample (Clash YAML, fictional nodes, no secrets). */
export const sample: () => string;
export const trace: (profile: ArrayBuffer, host: string) => string;
/** UTF-8 group/member JSON, including {} for an unpinned launch. */
export const prepare: (profile: ArrayBuffer, selections: ArrayBuffer, mtu: number) => void;
/** Taskpool only, between prepare and start. Failure leaves the TUN usable. */
export const bindHistory: (directory: string) => boolean;
export const start: (tunFd: number) => void;
export const snapshot: () => string;
/** Live TUN only. Acceptance is not state; read capabilities.requests from the next snapshot. */
export const setRequestCapture: (enabled: boolean) => boolean;
/** Taskpool only. Versioned controls over the running VPN's private socket. */
export const tunNetwork: (cache: string, session: string, request: ArrayBuffer) => string;
/** Taskpool only. Private results contain names and addresses; never persist a reply. */
export const tunMeasurements: (cache: string, session: string, request: ArrayBuffer) => string;
export const stop: () => void;
export const selectGroup: (group: string, member: string) => boolean;
export const traceConnection: (id: number) => string;
/** Live TUN only. Asynchronous A (1), AAAA (28) or existing Fake-IP mapping (12). */
export const dnsQuery: (name: string, kind: number) => Promise<string>;
/** Blocking, taskpool only. Isolated synthetic DNS pair, independent of the VPN. */
export const dnsLab: (fakeIp: boolean, capture: boolean) => string;
/** VPN extension only, after start. Binds private control, never starts recording. */
export const bindTunCapture: (cache: string, session: string) => boolean;
/** UI taskpool only. Private one-shot request to the identified running VPN. */
export const tunCapture: (cache: string, session: string, request: ArrayBuffer) => string;
/** Only upstream answers in the running session; preserve Fake-IP bindings. */
export const clearDnsCache: () => boolean;
