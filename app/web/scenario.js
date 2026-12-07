// Fixed PG-03 fixture commands. All transitions and observations come from PG-18.
export const POLICY_V2_BODY = Object.freeze({
  source_version_id: "policy-operations-v2",
  kind: "POLICY",
  scope_id: "OPERACIONES",
  scope_revision_id: "scope-operations-r2",
  valid_from: "2026-11-22T12:01:00Z",
  valid_to: null,
  supersedes_version_id: "policy-operations-v1",
  content: Object.freeze({ scope_id: "OPERACIONES", second_approval_above_cents: 40000 }),
});

const COMMANDS = new Map([
  ["policy-change", Object.freeze({
    path: "/sources/policy-operations/versions",
    sourceId: "policy-operations",
    body: POLICY_V2_BODY,
    permission: "PUBLISH_SOURCE",
  })],
  ["certificate-revocation", Object.freeze({
    path: "/sources/certificate-supplier-a/revocations",
    sourceId: "certificate-supplier-a",
    body: Object.freeze({ source_version_id: "certificate-supplier-a-v1" }),
    permission: "REVOKE_SOURCE",
  })],
]);
const BASELINE_ORDERS = ["OC101", "OC102", "OC103", "OC104"];
const OPEN_STATES = new Set(["PROPOSED", "REVIEW_REQUIRED", "BLOCKED", "VALIDATED"]);
const DIGEST = /^[a-f0-9]{64}$/u;

export function scenarioCommand(scenario) {
  const command = COMMANDS.get(scenario);
  if (!command) throw new RangeError("Unknown fixture scenario.");
  return command;
}

export function publishScenario(client, scenario) {
  const { sourceId, body, permission } = scenarioCommand(scenario);
  if (permission === "PUBLISH_SOURCE") return client.publishSource(sourceId, body);
  return client.revokeSource(sourceId, body);
}

function hasText(value) {
  return typeof value === "string" && value.length > 0;
}

function exactBinding(row) {
  return hasText(row?.action_id) && hasText(row.session_id) &&
    Number.isSafeInteger(row.action_revision) && row.action_revision > 0 &&
    hasText(row.payload_hash) && DIGEST.test(row.payload_hash);
}

export function preparationTargets(actions, scopeId = "") {
  return actions.filter((row) => exactBinding(row) && OPEN_STATES.has(row.action_state) &&
    (!scopeId || row.scope_id === scopeId));
}

function readyDecision(row) {
  return row.action_state === "VALIDATED" && row.decision?.status === "VALIDATED" &&
    row.decision.coverage_status === "COMPLETE" && hasText(row.current_decision_id) &&
    row.decision.decision_id === row.current_decision_id && row.receipt_id == null && row.receipt == null;
}

export function baselineReady(actions) {
  const targets = preparationTargets(actions);
  if (actions.length !== BASELINE_ORDERS.length || targets.length !== BASELINE_ORDERS.length) return false;
  const orders = new Set(targets.map((row) => row.order_id));
  const identities = new Set(targets.map((row) => row.action_id));
  const sessions = new Set(targets.map((row) => row.session_id));
  return BASELINE_ORDERS.every((order) => orders.has(order)) && identities.size === targets.length &&
    sessions.size === 1 && targets.every(readyDecision);
}

function recordedGroups(report) {
  const ids = {
    candidates: report.candidate_action_ids,
    uncertain: report.uncertain_action_ids,
    independent: report.independent_action_ids,
    terminal: report.terminal_observation_ids,
  };
  if (!Object.values(ids).every((group) => Array.isArray(group) && group.every(hasText))) return null;
  return ids;
}

function validReference(ref) {
  return hasText(ref?.label) && hasText(ref.id);
}

function validEdge(edge) {
  return hasText(edge?.relation) && validReference(edge.source) && validReference(edge.target);
}

function validPath(path) {
  if (!path) return false;
  return [path.path_id, path.action_id, path.cause].every(hasText) && validReference(path.origin) &&
    Array.isArray(path.edges) && path.edges.length > 0 && path.edges.every(validEdge);
}

function certified(report, groups, paths, limitations, shownActions) {
  const recorded = Object.values(groups).flat();
  const analyzed = report.analyzed_action_ids;
  return report.coverage_status === "COMPLETE" && groups.uncertain.length === 0 &&
    Array.isArray(analyzed) && analyzed.length === shownActions.size &&
    new Set(analyzed).size === analyzed.length && analyzed.every(id => shownActions.has(id)) &&
    recorded.length === shownActions.size && new Set(recorded).size === recorded.length &&
    recorded.every(id => shownActions.has(id)) && limitations.length === 0 &&
    paths.length === report.path_records.length;
}

function unavailableImpact() {
  return { status: "UNAVAILABLE", complete: false, candidates: [], uncertain: [], independent: [], paths: [], limitations: [] };
}

function cutoffTime(value) {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) return null;
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?Z$/u.exec(value);
  return match ? match[1] + (match[2] ?? "").padEnd(6, "0") : null;
}

function boundReadStatus(report, change) {
  const cut = report.read_cut;
  if (!cut || !change || !hasText(report.report_id) || cut.report_id !== report.report_id
    || cut.change_id !== report.change_id || cut.change_id !== change.event_id
    || cut.session_id !== report.session_id || cut.scope_id !== change.scope_id
    || (cut.scope_id !== null && !hasText(cut.scope_id))) return null;
  const origin = report.recorded_sequence;
  const sequence = report.report_recorded_sequence;
  const watermark = cut.knowledge_cutoff_sequence;
  if (!Number.isSafeInteger(origin) || origin < 1 || origin !== change.recorded_sequence
    || !Number.isSafeInteger(sequence) || sequence <= origin
    || typeof watermark !== "string" || !/^(0|[1-9][0-9]{0,18})$/u.test(watermark)) return null;
  const known = BigInt(watermark);
  const evaluatedAt = cutoffTime(report.evaluated_at);
  const readAt = cutoffTime(cut.effective_at);
  if (known > 9223372036854775807n || BigInt(sequence) > known
    || !evaluatedAt || !readAt || evaluatedAt > readAt) return null;
  const status = BigInt(sequence) === known && evaluatedAt === readAt ? "AT_READ_CUT" : "HISTORICAL";
  return status === cut.status ? status : null;
}

function impactContext(report, actions) {
  if (report?.durable !== true || !hasText(report.session_id)) return null;
  if (![report.path_records, report.limitations].every(Array.isArray)) return null;
  const groups = recordedGroups(report);
  const matched = actions.filter((row) => row?.session_id === report.session_id);
  return groups && matched.length ? { groups, matched } : null;
}

export function impactView(report, actions, change, completeActionPage) {
  const context = impactContext(report, actions);
  const status = context && boundReadStatus(report, change);
  if (!status) return unavailableImpact();
  const { groups, matched } = context;
  const select = (group) => {
    const identities = new Set(group);
    return matched.filter((row) => identities.has(row.action_id));
  };
  const validPaths = report.path_records.filter(validPath);
  const shownActions = new Set(matched.map((row) => row.action_id));
  const paths = validPaths.filter((path) => shownActions.has(path.action_id));
  const limitations = [...report.limitations];
  const complete = status === "AT_READ_CUT" && completeActionPage && shownActions.size === matched.length &&
    certified(report, groups, paths, limitations, shownActions);
  return {
    status,
    complete,
    candidates: select(groups.candidates),
    uncertain: select(groups.uncertain),
    independent: complete ? select(groups.independent) : [],
    paths,
    limitations,
  };
}

export function reviewTargets(view) {
  if (!view.complete) return [];
  return view.candidates.filter((row) => row.action_state === "REVIEW_REQUIRED" && exactBinding(row));
}
