import { useState, useEffect, useRef } from "react";

type Operation = { status: string; operation: string; stage: string; message: string; current: number; total: number; updated_at: string; scope_current?: number; scope_total?: number; firewall?: string; entity?: string };
async function readApi(url: string, options?: RequestInit) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(15000) });
  const payload = await response.json();
  if (!response.ok) {
    const error = new Error(payload?.error?.message || "상태 조회 실패 · 연결을 확인해 주세요");
    Object.assign(error, { status: response.status }); throw error;
  }
  return payload.data;
}
function decodePathResult(value: any): any {
  if (value?.format !== "smu-firewall-path-graph-v1") return value;
  if (!Array.isArray(value.nodes) || !Array.isArray(value.texts)) throw new Error("분석 결과 형식 오류");
  const objects: any[] = value.nodes.map((node: any) => node.type === "list" ? [] : Object.create(null));
  const read = (item: any): any => {
    if (item && typeof item === "object") {
      if (Number.isInteger(item.$path_ref) && item.$path_ref >= 0 && item.$path_ref < objects.length) return objects[item.$path_ref];
      if (Number.isInteger(item.$path_text) && item.$path_text >= 0 && item.$path_text < value.texts.length) return value.texts[item.$path_text];
      throw new Error("분석 결과 참조 오류");
    }
    return item;
  };
  value.nodes.forEach((node: any, index: number) => {
    if (node.type === "list") node.items.forEach((item: any) => objects[index].push(read(item)));
    else Object.entries(node.items).forEach(([key, item]) => { objects[index][key] = read(item); });
  });
  return read(value.root);
}
type Member = { name: string; resolved?: string[]; values?: string[]; matched?: boolean };
type Condition = { objects?: string[]; query?: string; matchType?: string; matched?: boolean; isGroup?: boolean; memberCount?: number; matchedMembers?: Member[]; members?: Member[]; value?: string };
type DecisionEvidence = { kind: string; flow: { source?: string; destination?: string; peer?: string; protocol?: string; port?: number | null; serviceScope?: string }; rule?: { name: string; action?: string; priority?: number | null; firstMatchVerified?: boolean }; name?: string; phase?: string; direction?: string; interfaces?: { ingress?: string; egress?: string }; conditions?: Record<string, Condition>; conclusion: string; translation?: { original: string; translated: string; object?: string; translatedPort?: number }; groups?: { id: string; name: string }[]; allows?: { group?: string; protocol?: string; fromPort?: number | string; toPort?: number | string; address?: string; addressMatched?: boolean; description?: string }[] };
type NetworkPlan = { hops: { kind: string; label: string; firewall?: string; certainty: string; reason: string; route?: { network?: string; interface?: string; gateway?: string } }[]; translations: { kind: string; original: string; translated: string; rule: string; serviceConditional: boolean }[]; complete: boolean; source: string; destination: string; resolvedDestination: string };
type NetworkVariant = { networkPath: NetworkPlan; reason?: string; services: { protocol: string; fromPort: number | null; toPort: number | null }[] };
type ServiceVariant = { label: string; status: Status; ranges: { fromPort: number | null; toPort: number | null }[]; result: ServiceCase };
type Status = "PASS" | "BLOCK" | "WARNING" | "UNKNOWN" | "NOT_REACHED";
type Summary = {
  status: Status; source?: string; destination?: string; service?: string;
  primaryReason: string; causeSummary?: string; blockedAt?: string | null; matchedRule?: string;
  ingressZone?: string; egressZone?: string; action?: string; warnings?: string[];
};
type Step = {
  decisionEvidence?: DecisionEvidence;
  type: string; label: string; status: Status; reason: string; firewall?: string;
  ingressZone?: string; egressZone?: string; matchedRule?: { rule: string; action?: string; sourceObject?: string; destinationObject?: string; service?: string } | null;
  action?: string; rule?: string; evidence?: Record<string, string | null>;
  translation?: { original: string; translated: string; originalPort?: number; translatedPort?: number };
  route?: { routeType?: string; network?: string; interface?: string; zone?: string; gateway?: string } | null;
  gateway?: { Name?: string; "Gateway IP"?: string; Type?: string; Weight?: string } | null;
  awsSg?: { direction?: string; state?: string; reason?: string; matches?: { description?: string; ruleId?: string; protocol?: string; fromPort?: number; toPort?: number }[] };
};
type Progress = { nodes: { id: string; title: string; type?: string; status: Status; reason: string }[]; links: { from: string; to: string; active: boolean; status: Status }[] };
type Case = { networkPath?: NetworkPlan | null; networkPathVariants?: NetworkVariant[]; serviceVariants?: ServiceVariant[]; coveredNetworks?: string[]; returnPath?: { required?: boolean; status: Status; reason: string }; pathContext?: string; target?: string; source?: string; destination?: string; summary: Summary; analysisPath: Step[]; progress?: Progress; serviceResults?: ServiceCase[]; networkResults?: Case[]; resolvedResults?: Case[] };
type ServiceCase = Case & { protocol: string; fromPort: number | null; toPort: number | null; protocolNumber?: number; protocolNumbers?: number[] };
type Group = { policyCount?: number; miniPath?: Progress; relatedPolicies?: { id: string; rule: string; firewall: string; action: string; service: string }[]; networks?: string[]; fqdns?: string[]; label: string; status: Status; reason: string; site?: string; zone?: string; results: Case[]; publication?: { publishedVia: string; rule: string } };
type LegacyStep = { kind: string; label: string; firewall?: string; state: string; reason?: string; policy?: { state: string; matchedRule?: Step["matchedRule"] }; routing?: { destination: Step["route"] } };
type Result = Case & { configuration?: { refreshedAt?: string; firewalls: Record<string, string> }; policyCount?: number; analysisMode?: string; mode?: string; groups?: Group[]; resolvedResults?: Case[]; checkedAt?: string; steps?: LegacyStep[]; source?: string; destination?: string };
const labels: Record<Status, string> = { PASS: "허용", BLOCK: "차단", WARNING: "주의", UNKNOWN: "판정 불가", NOT_REACHED: "도달하지 않음" };
const tone = (status: Status) => status === "PASS" ? "success" : status === "BLOCK" ? "fail" : "exists";
const legacyPolicy: Record<string, string> = { no_matching_rule: "매칭 정책 없음 · 기본 Drop", service_varies: "서비스별 결과 상이" };

function Badge({ status }: { status: Status }) {
  return <span className={`result-pill ${tone(status)}`} data-status={status}>{labels[status]} · {status}</span>;
}
function PathProgress({ progress, context }: { progress: Progress; context?: string }) {
  return <nav className="panel path-progress" aria-label="패킷 이동 경로">{context && <p>{context}</p>}<ol>{progress.nodes.map((node, index) => <li key={node.id} data-status={node.status} data-link-active={index === 0 || progress.links[index - 1]?.active ? "true" : "false"}>
    <span className="path-progress-dot" aria-hidden="true">{node.status === "BLOCK" ? "✕" : node.status === "NOT_REACHED" ? "○" : "✓"}</span>
    <b>{node.title}</b><small>{labels[node.status]}</small>
  </li>)}</ol></nav>;
}
const addressLabel = (value?: string) => (value || "-").replace(/\/(?:32|128)$/, "");
const flowService = (flow: DecisionEvidence["flow"]) => (flow.serviceScope ? shortScope(flow.serviceScope) : "") || `${flow.protocol || "ANY"}/${flow.port ?? "ANY"}`;
function MatchCell({ label, condition }: { label: string; condition?: Condition }) {
  const matched = condition?.matchedMembers || [];
  const members = condition?.members || [];
  const objects = condition?.objects || [];
  const shown = matched.slice(0, 2);
  const other = members.filter(member => !shown.some(item => item.name === member.name));
  const grouped = condition?.isGroup;
  const names = grouped ? objects.slice(0, 1) : matched.length ? matched.map(item => item.name).slice(0, 2) : objects.slice(0, 2);
  const match = condition?.matched ?? matched.length > 0;
  const any = condition?.matchType === "any" || matched.some(item => item.name.toUpperCase() === "ANY");
  const matchType: Record<string, string> = { host: "Host 직접 일치", network: "Network 포함", group_member: "Group Member 일치", interface_alias: "Interface / Alias 일치" };
  const renderMember = (item: Member) => <div key={item.name}><b>{item.name}</b>{(item.resolved || item.values)?.filter(text => text !== item.name).map(text => <span key={text}>{text}</span>)}</div>;
  return <section aria-label={`${label} Match`}>
    <h4>{label}</h4><small>정책 {grouped ? "Group" : "조건"}</small><div>{names.join(" · ") || "조건 미확정"}</div>
    {!any && shown.length > 0 && <div className="path-match-members"><small>일치 {label === "SERVICE" ? "Service" : "Member"}</small>{shown.map(renderMember)}</div>}
    <small>현재 값</small><div>{label === "SERVICE" ? shortScope(condition?.query || "미확정") : addressLabel(condition?.query)}</div>
    <div className="path-match-result">{match ? `✓ ${any ? "ANY 조건으로 일치" : matchType[condition?.matchType || ""] || "Service 조건 일치"}` : "△ 일치 근거 미확정"}</div>
    {other.length > 0 && <details><summary>다른 {label === "SERVICE" ? "Service" : "Member"} +{other.length}</summary><div className="path-match-members">{other.map(renderMember)}</div></details>}
  </section>;
}
function DecisionExplanation({ value, status }: { value: DecisionEvidence; status: Status }) {
  const rule = value.rule;
  const zones = [value.conditions?.sourceZone?.value, value.conditions?.destinationZone?.value];
  const interfaces = [value.interfaces?.ingress, value.interfaces?.egress];
  const decision = value.kind === "firewall" && rule?.firstMatchVerified
    ? `${status === "BLOCK" ? "✕" : "✓"} 설정 순서상 현재 Flow와 최초로 일치한 ${status === "BLOCK" ? "Drop" : "Allow"} Rule입니다.`
    : value.conclusion;
  return <section className="path-detail" aria-label="정리된 판정 근거">
    <header className="path-detail-header"><div><small>{value.kind === "aws_sg" ? "Security Group 검사" : value.kind === "nat" ? `적용 NAT · ${value.phase}` : "적용 정책"}</small><h4>{rule?.name || value.name || (value.kind === "aws_sg" ? `AWS SG ${value.direction}` : "적용 정책 미확정")}</h4></div><Badge status={status} />
      <div className="path-facts">{rule?.action && <span>Action {rule.action}</span>}{rule?.priority != null && <span>Rule #{rule.priority}</span>}{zones.some(Boolean) && <span>Zone {zones.map(item => item || "미확정").join(" → ")}</span>}{interfaces.some(Boolean) && <span>Interface {interfaces.map(item => item || "미확정").join(" → ")}</span>}{rule && !rule.firstMatchVerified && <span>최초 적용 순서 미확정</span>}</div>
    </header>
    <div className="path-detail-flow"><small>현재 Flow</small><b>{addressLabel(value.flow.source)} → {addressLabel(value.flow.destination)}</b><span>{flowService(value.flow)}</span></div>
    {value.kind === "aws_sg" ? <div className="path-sg-rows" aria-label="Security Groups">{value.groups?.map(group => {
      const matches = value.allows?.filter(item => item.group === group.name) || [];
      return <div key={group.id || group.name}><b>{group.name}</b><span>{matches.length ? `Allow Match ${matches.length}건` : status === "BLOCK" ? "Match 없음" : "확정된 Match 없음"}</span>{matches.map((item, i) => <small key={i}>{item.description && `${item.description} · `}{item.protocol}/{item.fromPort === item.toPort ? item.fromPort : `${item.fromPort}–${item.toPort}`} · {item.address}{item.addressMatched ? " · ✓ 주소 범위 일치" : ""}</small>)}</div>;
    })}</div> : <><div className="firewall-detail-grid path-match-matrix"><MatchCell label="SOURCE" condition={value.conditions?.source} /><MatchCell label="DESTINATION" condition={value.conditions?.destination} /><MatchCell label="SERVICE" condition={value.conditions?.service} /></div>
      {value.translation && <div className="path-facts"><span>Original {value.translation.original}</span><span>Translated {value.translation.object} · {value.translation.translated}{value.translation.translatedPort != null ? `:${value.translation.translatedPort}` : ""}</span></div>}</>}
    <footer>{decision}</footer>
  </section>;
}
type DisplayNode = { title: string; status: Status | "NEUTRAL"; secondary?: string };
function NetworkPathView({ plan, steps = [], progress }: { plan: NetworkPlan; steps?: Step[]; progress?: Progress }) {
  const specific = steps.length > 0;
  const nodes: DisplayNode[] = [{ title: "Source", status: specific ? progress?.nodes[0]?.status || "PASS" : "NEUTRAL" }];
  let cursor = 0, stopped = false;
  const appendStep = (step: Step) => { nodes.push({ title: step.label, status: step.status, secondary: step.route?.interface }); if (["BLOCK", "UNKNOWN", "WARNING"].includes(step.status)) stopped = true; };
  while (cursor < steps.length && steps[cursor].type === "aws_sg" && steps[cursor].awsSg?.direction === "Outbound") appendStep(steps[cursor++]);
  for (const hop of plan.hops) {
    if (hop.kind === "aws_network" && specific && steps.slice(0, cursor).some(step => step.type === "aws_sg" && step.awsSg?.direction === "Inbound")) continue;
    const matches = (step: Step) => hop.kind === "aws_network" ? step.type === "aws_sg" && step.awsSg?.direction === "Inbound" : step.firewall === hop.firewall && (hop.kind === "network_firewall" ? ["firewall", "configuration"].includes(step.type) : hop.kind === "network_endpoint" ? ["firewall_local", "firewall_endpoint", "published_address"].includes(step.type) : step.type === hop.kind);
    const offset = steps.slice(cursor).findIndex(matches);
    if (offset >= 0) {
      const index = cursor + offset;
      for (; cursor <= index; cursor++) appendStep(steps[cursor]);
    } else {
      // Only actual aws_sg decisions create SG nodes. A common AWS attachment is topology.
      nodes.push({ title: hop.kind === "aws_network" ? "AWS Network" : hop.label, status: specific && stopped ? "NOT_REACHED" : "NEUTRAL", secondary: hop.route?.interface });
    }
  }
  for (; cursor < steps.length; cursor++) appendStep(steps[cursor]);
  nodes.push({ title: "Destination", status: specific ? progress?.nodes.at(-1)?.status || (stopped ? "NOT_REACHED" : "UNKNOWN") : "NEUTRAL" });
  return <section className="panel path-progress" aria-label="구성 기준 Network Path" data-mode={specific ? "SERVICE" : "COMMON"}><h3>Network Path</h3><p>{specific ? "Route / Interface 구성 경로에 실제 정책 판정을 반영합니다. 차단 이후 구간은 미도달로 표시합니다." : "공통 Network Topology · 서비스 선택 전에는 중립색으로 표시합니다."}</p><ol>{nodes.map((node, i) => <li key={i} data-status={node.status} data-link-active={node.status !== "NOT_REACHED"}>
    <span className="path-progress-dot" aria-hidden="true">{node.status === "PASS" ? "✓" : node.status === "BLOCK" ? "✕" : ["UNKNOWN", "WARNING"].includes(node.status) ? "△" : "○"}</span><b>{node.title}</b><small>{node.status === "NEUTRAL" ? node.secondary || "구성 경로" : <><Badge status={node.status} />{node.secondary && ` · ${node.secondary}`}</>}</small>
  </li>)}</ol>{!plan.complete && <small>Snapshot에서 확인되는 구간까지 표시합니다.</small>}</section>;
}
const shortScope = (label: string) => { const parts = label.split(", "); return parts.length > 5 ? `${parts.slice(0, 5).join(", ")} 외 ${parts.length - 5}개` : label; };
function ServiceDecisions({ items, selected, onSelect, serviceName }: { items: ServiceVariant[]; selected: ServiceCase | null; onSelect: (value: ServiceCase | null) => void; serviceName: string }) {
  return <section className="panel path-service-results" aria-label="서비스별 정책 판정"><header><h2>서비스별 정책 판정</h2><p>{serviceName} · 서비스 범위별 결과를 확인하세요.</p><div className="path-facts"><span>허용 {items.filter(item => item.status === "PASS").length}개 범위</span><span>차단 {items.filter(item => item.status === "BLOCK").length}개 범위</span><span>주의 {items.filter(item => !["PASS", "BLOCK"].includes(item.status)).length}개 범위</span></div></header>
    {selected && <div className="source-filters exception-tabs"><button onClick={() => onSelect(null)}>전체 요약</button></div>}
    <div className="path-result-list">{items.map((item, i) => <section className="panel path-result-card" key={i} data-status={item.status} data-open={selected === item.result}>
      <button className="path-card-toggle" aria-label={`서비스 결과: ${shortScope(item.label)}`} aria-pressed={selected === item.result} aria-expanded={selected === item.result} onClick={() => onSelect(selected === item.result ? null : item.result)}>
        <div className="path-card-identity"><div><h3>{shortScope(item.label)}</h3><p>{item.result.summary.blockedAt ? `${item.result.summary.blockedAt} · ` : ""}{item.result.summary.primaryReason}</p></div></div><Badge status={item.status} /><span aria-hidden="true">{selected === item.result ? "▴" : "▾"}</span>
      </button>{selected === item.result && <div className="path-card-expanded"><p>서비스 범위: {item.label}</p>{item.result.summary.blockedAt && <p>차단 지점: {item.result.summary.blockedAt}</p>}</div>}
    </section>)}</div>
  </section>;
}
function StepCard({ step }: { step: Step }) {
  const evidence = step.evidence || (step.awsSg ? { Direction: step.awsSg.direction || step.label, Rule: step.awsSg.matches?.map(item => item.description || item.ruleId).filter(Boolean).join("; ") || "-" } : {});
  return <li className="path-vertical-step" data-status={step.status}><article className="panel">
    <header><h3>{step.label}</h3><Badge status={step.status} /></header>
    {step.status === "NOT_REACHED" ? <p>앞 단계에서 차단되어 이 단계에 도달하지 않았습니다.</p> : <>
      {step.type === "firewall" && <><b>{step.matchedRule?.rule || (step.status === "BLOCK" ? "기본 Drop / 일치 Rule 없음" : "단일 적용 Rule 없음")}</b><div className="path-facts"><span>{step.ingressZone || "미확정"} → {step.egressZone || "미확정"}</span>{step.decisionEvidence?.interfaces && <span>{step.decisionEvidence.interfaces.ingress} → {step.decisionEvidence.interfaces.egress}</span>}{step.decisionEvidence && <span>{flowService(step.decisionEvidence.flow)}</span>}</div></>}
      {step.translation && <p>{step.translation.original} → <b>{step.translation.translated}</b>{step.rule && <> · Rule: {step.rule}</>}</p>}
      {step.route && ["route", "return_route"].includes(step.type) && <div className="path-facts"><span>{step.route.routeType || "Static"} <b>{step.route.network}</b></span><span>Interface <b>{step.route.interface || "-"}</b> / Zone <b>{step.route.zone || "-"}</b></span>{step.route.gateway && <span>Gateway <b>{step.route.gateway}</b></span>}</div>}
      {step.gateway && <p>{step.gateway["Gateway IP"]} · {step.gateway.Type} · Weight {step.gateway.Weight || "-"} · 설정 기준</p>}
      {(!step.translation || step.status !== "PASS") && <p>{step.reason}</p>}
      {step.decisionEvidence ? <details><summary>판정 근거 보기</summary><DecisionExplanation value={step.decisionEvidence} status={step.status} /></details> : Object.keys(evidence).length > 0 && <details><summary>판정 근거 보기</summary><dl className="path-evidence">{Object.entries(evidence).filter(([, value]) => value).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl></details>}
    </>}
  </article></li>;
}
// Only old API responses need this compatibility adapter. New responses own all transitions.
function legacyView(steps: LegacyStep[], source: string, destination: string): Case {
  let blocked = false;
  const path: Step[] = steps.map(item => {
    const state = item.policy?.state || item.state;
    const status: Status = blocked ? "NOT_REACHED" : ["deny", "no_matching_rule", "FAIL"].includes(state) ? "BLOCK" : ["allow", "PASS"].includes(state) ? "PASS" : "UNKNOWN";
    if (status === "BLOCK") blocked = true;
    return { type: item.kind, label: item.label, status, reason: item.reason || legacyPolicy[state] || state, matchedRule: item.policy?.matchedRule, action: item.policy?.matchedRule?.action, route: item.routing?.destination };
  });
  const nodes = [{ id: "source", title: "Source", status: "PASS" as Status, reason: source }, ...path.map((item, i) => ({ id: `legacy-${i}`, title: item.label, status: item.status, reason: item.reason })), { id: "destination", title: "Destination", status: (blocked ? "NOT_REACHED" : "UNKNOWN") as Status, reason: destination }];
  return { summary: { status: blocked ? "BLOCK" : "UNKNOWN", source, destination, primaryReason: path.find(step => step.status === "BLOCK")?.reason || "레거시 API 분석 결과" }, analysisPath: path, progress: { nodes, links: nodes.slice(1).map((node, i) => ({ from: nodes[i].id, to: node.id, active: node.status !== "NOT_REACHED", status: node.status })) } };
}
const serviceLabel = (item: ServiceCase) => item.protocol === "IP" ? `IP / ${item.protocolNumbers?.join(", ") || item.protocolNumber}` : `${item.protocol} / ${item.fromPort === null ? "전체" : item.fromPort === item.toPort ? item.fromPort : `${item.fromPort}–${item.toPort}`}`;

function MiniPath({ progress, sourceLabel, destinationLabel }: { progress?: Progress; sourceLabel?: string; destinationLabel?: string }) {
  if (!progress?.nodes.length) return <span className="mini-path-empty">경로 데이터 없음</span>;
  const nodes = progress.nodes;
  return <ol className="mini-path" aria-label="요약 경로">{nodes.map((node, i) => <li key={node.id} data-status={node.status} data-link-active={i === 0 || node.status !== "NOT_REACHED"}><span>{node.status === "BLOCK" ? "✕" : node.status === "NOT_REACHED" ? "○" : "✓"}</span><small>{(node.type === "source" ? sourceLabel || node.title : node.type === "destination" ? destinationLabel || node.title : node.title).replace(" Firewall", " FW")}</small></li>)}</ol>;
}

export function FirewallPathCheckPage() {
  const [source, setSource] = useState("");
  const [destination, setDestination] = useState("");
  const [protocol, setProtocol] = useState("TCP");
  const [port, setPort] = useState("");
  const [protocolNumber, setProtocolNumber] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [selected, setSelected] = useState<Case | null>(null);
  const [resolved, setResolved] = useState<Case | null>(null);
  const [network, setNetwork] = useState<Case | null>(null);
  const [service, setService] = useState<ServiceCase | null>(null);
  const [openedGroup, setOpenedGroup] = useState<number | null>(null);
  const [filter, setFilter] = useState("ALL");
  const [refreshing, setRefreshing] = useState(false);
  const [loading, setLoading] = useState(false);
  const [configurationTime, setConfigurationTime] = useState<string | null>(null);
  const [configurationLoaded, setConfigurationLoaded] = useState(false);
  const [operation, setOperation] = useState<Operation | null>(null);
  const [clock, setClock] = useState(Date.now());
  const [pendingJob, setPendingJob] = useState<string | null>(null);
  const mounted = useRef(true);
  const monitorVersion = useRef(0);
  const monitor = async (id: string) => {
    const version = ++monitorVersion.current;
    setLoading(true); setPendingJob(id);
    try {
      while (mounted.current && version === monitorVersion.current) {
        const job = await readApi(`/api/jobs/${id}`);
        if (!mounted.current || version !== monitorVersion.current) return;
        if (job.progress) setOperation(job.progress);
        if (job.status === "completed" || job.status === "failed") {
          sessionStorage.removeItem("smu-firewall-path-job"); setPendingJob(null);
          if (job.status === "failed") throw new Error(job.error?.message || "분석 실패");
          const completed = decodePathResult(job.result);
          setResult(completed); setConfigurationTime(current => {
            const received = completed?.configuration?.refreshedAt;
            return received && (!current || !Number.isFinite(Date.parse(current)) || Date.parse(received) >= Date.parse(current)) ? received : current;
          });
          return;
        }
        await new Promise(resolve => setTimeout(resolve, 700));
      }
    } catch (reason) {
      if (mounted.current) {
        if ((reason as { status?: number }).status === 404) {
          sessionStorage.removeItem("smu-firewall-path-job"); setPendingJob(null); setOperation(null);
          setError("작업 상태를 찾을 수 없습니다. 다시 분석해 주세요.");
        } else setError(String(reason));
      }
    }
    finally { if (mounted.current && version === monitorVersion.current) setLoading(false); }
  };
  useEffect(() => {
    mounted.current = true;
    readApi("/api/firewall/configuration/status").then(data => {
      if (!mounted.current) return;
      setConfigurationTime(data?.configuration?.refreshedAt || null); setConfigurationLoaded(true);
      if (data?.running) { setRefreshing(true); if (data.progress) setOperation(data.progress); }
    }).catch(reason => { if (mounted.current) setError(String(reason)); });
    const previous = sessionStorage.getItem("smu-firewall-path-job");
    if (previous) void monitor(previous);
    return () => { mounted.current = false; monitorVersion.current++; };
  }, []);
  const [error, setError] = useState("");
  useEffect(() => {
    if (operation?.status !== "running") return;
    setClock(Date.now());
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [operation?.status]);
  const usesPort = protocol === "TCP" || protocol === "UDP";
  const usesProtocolNumber = protocol === "IP";
  const run = async (refresh = false) => {
    setLoading(true); setError(""); setResult(null); setOpenedGroup(null); setFilter("ALL"); setSelected(null); setResolved(null); setNetwork(null); setService(null);
    try {
      if (!source.trim() && !destination.trim()) return;
      const job = await readApi("/api/jobs/firewall-path-analysis", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source, destination, protocol, port: usesPort && port.trim() ? Number(port) : null, protocolNumber: protocol === "IP" && protocolNumber.trim() ? Number(protocolNumber) : null }) });
      sessionStorage.setItem("smu-firewall-path-job", job.id);
      await monitor(job.id);
    } catch (reason) { setError(String(reason)); } finally { setLoading(false); }
  };
  const runRef = useRef(run); runRef.current = run;
  const refreshConfiguration = async () => {
    setError("");
    try {
      const response = await fetch("/api/firewall/configuration/refresh", { method: "POST", signal: AbortSignal.timeout(15000) });
      if (!response.ok) throw new Error("Configuration Refresh 시작 실패");
      const payload = await response.json();
      if (payload.data.progress) setOperation(payload.data.progress);
      setRefreshing(true);
    } catch (reason) { setError(String(reason)); }
  };
  useEffect(() => {
    if (!refreshing) return;
    let cancelled = false, timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const response = await fetch("/api/firewall/configuration/status", { signal: AbortSignal.timeout(15000) });
        if (!response.ok) throw new Error("Configuration Refresh 상태 조회 실패");
        const payload = await response.json();
        if (cancelled) return;
        if (typeof payload?.data?.running !== "boolean") throw new Error("Configuration Refresh 상태 응답 형식 오류");
        setConfigurationTime(payload.data.configuration?.refreshedAt || null); setConfigurationLoaded(true);
        if (payload.data.progress) setOperation(payload.data.progress);
        if (payload.data.running) timer = setTimeout(poll, 1000);
        else {
          const failures = Object.entries(payload.data.firewalls || {}).filter(([, value]) => (value as { refresh_status?: string }).refresh_status === "failed");
          const failureText = failures.map(([name, value]) => { const item = value as { error_code?: string; diagnostics?: { entity: string; reason: string; http_status?: number; api_code?: string }[] }; return `${name}: ${item.diagnostics?.map(error => `${error.entity} ${error.reason}${error.http_status ? ` HTTP ${error.http_status}` : ""}${error.api_code ? ` API ${error.api_code}` : ""}`).join("; ") || item.error_code || "최신화 실패"}`; }).join(" / ");
          setRefreshing(false); await runRef.current(false);
          if (failureText) setError(failureText);
        }
      } catch (reason) { if (!cancelled) { setRefreshing(false); setError(String(reason)); } }
    };
    timer = setTimeout(poll, 500);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [refreshing]);
  const oneSided = result?.mode === "SOURCE_REACHABILITY" || result?.mode === "DESTINATION_EXPOSURE";
  const rootView = result?.analysisPath ? result : result ? legacyView(result.steps || [], source, destination) : null;
  const outerScope = selected || rootView;
  const scope = resolved || outerScope;
  const parent = network || scope;
  const view = service || parent;
  const summary = service?.summary || network?.summary || resolved?.summary || selected?.summary || result?.summary || rootView?.summary;
  const choose = (item: Case) => { setSelected(item); setResolved(null); setNetwork(null); setService(null); };
  const serviceItems: ServiceVariant[] = parent?.serviceVariants?.length ? parent.serviceVariants : (parent?.serviceResults || []).map(item => ({ label: serviceLabel(item), status: item.summary.status, ranges: [{ fromPort: item.fromPort, toPort: item.toPort }], result: item }));
  const anySummary = serviceItems.length > 0 && !service;
  const serviceCounts = { pass: serviceItems.filter(item => item.status === "PASS").length, block: serviceItems.filter(item => item.status === "BLOCK").length, attention: serviceItems.filter(item => !["PASS", "BLOCK"].includes(item.status)).length };
  const renderDetails = () => (view && <section className="path-selected-result path-expanded" key={`${selected?.target || "root"}-${service ? serviceLabel(service) : "all"}`}>
        <div className="path-expanded-flow">
        {oneSided && (outerScope?.resolvedResults?.length || 0) > 1 ? <section className="panel path-service-results"><h2>Resolve IP별 판정</h2><label>Resolve IP<select aria-label="Resolve IP" value={resolved ? outerScope!.resolvedResults!.indexOf(resolved) : -1} onChange={event => { setResolved(outerScope!.resolvedResults?.[Number(event.target.value)] || null); setNetwork(null); setService(null); }}><option value={-1}>전체 IP 요약</option>{outerScope!.resolvedResults!.map((item, i) => <option key={i} value={i}>{item.source} → {item.destination} · {labels[item.summary.status]}</option>)}</select></label></section> : null}
        {scope?.networkResults?.length ? <section className="panel path-service-results"><h2>Network별 판정</h2><label>Network 범위<select aria-label="Network 범위" value={network ? scope.networkResults.indexOf(network) : -1} onChange={event => { setNetwork(scope.networkResults?.[Number(event.target.value)] || null); setService(null); }}><option value={-1}>전체 범위 요약</option>{scope.networkResults.map((item, i) => <option key={i} value={i}>{item.target} · {labels[item.summary.status]}</option>)}</select></label></section> : null}
        {view.networkPath ? <NetworkPathView plan={view.networkPath} steps={service || !view.serviceVariants?.length ? view.analysisPath : []} progress={view.progress} /> : view.networkPathVariants?.length ? <section className="panel"><h3>서비스 조건으로 경로/변환이 변경됨</h3>{view.networkPathVariants.map((variant, i) => <details key={i} open={i === 0}><summary>{variant.services.map(item => `${item.protocol}/${item.fromPort === item.toPort ? item.fromPort : `${item.fromPort}–${item.toPort}`}`).join("; ")}</summary><p>{variant.reason}</p><NetworkPathView plan={variant.networkPath} /></details>)}</section> : !oneSided && view.progress && <PathProgress progress={view.progress} context={view.pathContext} />}
        {(parent?.serviceVariants?.length || parent?.serviceResults?.length) ? <ServiceDecisions items={serviceItems} selected={service} onSelect={setService} serviceName={parent?.summary.service || "ANY"} /> : null}
        {(view.coveredNetworks?.length || 0) > 1 && <details className="panel"><summary>동일한 경로 조건의 주소 범위 {view.coveredNetworks!.length}개</summary><p>{view.coveredNetworks!.join("; ")}</p></details>}
        {(!view.serviceVariants?.length || service) && <><ol className="path-diagram path-vertical" aria-label="패킷 단계별 판정"><li className="path-vertical-step" data-status="PASS"><article className="panel"><h3>Source</h3><p>{view.summary.source || source}</p></article></li>{view.analysisPath.map((step, i) => <StepCard step={step} key={i} />)}<li className="path-vertical-step" data-status={view.progress?.nodes.at(-1)?.status || "UNKNOWN"}><article className="panel"><h3>Destination</h3><Badge status={view.progress?.nodes.at(-1)?.status || "UNKNOWN"} /><p>{view.progress?.nodes.at(-1)?.reason || view.summary.destination || destination}</p></article></li></ol>
        {view.returnPath && view.returnPath.status !== "NOT_REACHED" && view.returnPath.required !== false && <section className="panel" aria-label="Return Path"><h3>Return Path</h3><Badge status={view.returnPath.status} /><p>{view.returnPath.reason}</p></section>}</>}
        </div><aside className="panel path-decision-panel" aria-label="최종 판단"><h3>최종 판정</h3>{summary && (anySummary ? <><Badge status={summary.status} />{summary.status === "WARNING" && <p><b>서비스별 결과 · MIXED</b></p>}<p>{serviceItems.length > 1 ? "서비스별 결과가 다릅니다." : "전체 서비스 범위의 정책 결과입니다."}</p><div className="path-facts"><span>허용 범위 {serviceCounts.pass}</span><span>차단 범위 {serviceCounts.block}</span><span>주의 범위 {serviceCounts.attention}</span></div><p>상세 결과는 서비스별 정책 판정에서 확인하세요.</p></> : <><Badge status={summary.status} /><dl className="path-evidence">{summary.blockedAt && <div><dt>차단 지점</dt><dd>{summary.blockedAt}</dd></div>}{summary.matchedRule && <div><dt>Matched Rule</dt><dd>{summary.matchedRule}</dd></div>}{summary.action && <div><dt>Action</dt><dd>{summary.action}</dd></div>}{summary.ingressZone && <div><dt>구간</dt><dd>{summary.ingressZone} → {summary.egressZone}</dd></div>}</dl><p>{summary.primaryReason}</p></>)}</aside>
      </section>);
  const counts = { ALL: result?.groups?.length || 0, PASS: 0, BLOCK: 0, ATTENTION: 0 };
  result?.groups?.forEach(group => { if (group.status === "PASS") counts.PASS++; else if (group.status === "BLOCK") counts.BLOCK++; else counts.ATTENTION++; });
  const statusOrder: Record<Status, number> = { PASS: 0, BLOCK: 1, WARNING: 2, UNKNOWN: 3, NOT_REACHED: 4 };
  const orderedGroups = result?.groups?.map((group, i) => ({ group, i })).sort((a, b) => statusOrder[a.group.status] - statusOrder[b.group.status]);
  return <><header className="topbar"><div><p className="breadcrumb">Response / Firewall / Firewall Path Analysis</p><h1>Firewall Path Analysis</h1></div><div className="path-config-status"><small>Configuration 기준 {configurationTime ? new Date(configurationTime).toLocaleString("ko-KR", { timeZone: "Asia/Seoul" }) : configurationLoaded ? "저장된 Snapshot 없음" : "Snapshot 상태 확인 중"}</small><button disabled={refreshing || loading} onClick={refreshConfiguration}>{refreshing ? "최신 정보 조회 중..." : "최신 정보 다시 조회"}</button></div></header>
    <section className="panel path-check-form"><div className="integration-form-pair"><label>Source IP / CIDR / FQDN<input placeholder="(선택)" value={source} onChange={event => setSource(event.target.value)} /></label><label>Destination IP / CIDR / FQDN<input placeholder="(선택)" value={destination} onChange={event => setDestination(event.target.value)} /></label></div><div className="integration-form-pair"><label>Protocol<select value={protocol} onChange={event => { const value = event.target.value; setProtocol(value); if (!["TCP", "UDP"].includes(value)) setPort(""); if (value !== "IP") setProtocolNumber(""); }}><option value="ANY">ANY</option><option value="TCP">TCP</option><option value="UDP">UDP</option><option value="ICMP">ICMP</option><option value="ICMPV6">ICMPv6</option><option value="IP">IP</option></select></label><label>{usesProtocolNumber ? "Protocol Number (Optional)" : "Destination Port (Optional)"}<input type="number" min={usesProtocolNumber ? 0 : 1} max={usesProtocolNumber ? 255 : 65535} value={usesProtocolNumber ? protocolNumber : port} onChange={event => usesProtocolNumber ? setProtocolNumber(event.target.value) : setPort(event.target.value)} placeholder={usesPort || usesProtocolNumber ? "ANY" : "Port 미사용"} disabled={!usesPort && !usesProtocolNumber} /></label></div><div className="firewall-buttons"><button className="primary-action" disabled={loading || (!source.trim() && !destination.trim())} onClick={() => run(false)}>{loading ? "분석 중..." : "분석"}</button></div>{error && <div className="error-banner">{error}</div>}</section>
    {!operation && !loading && pendingJob && <section className="panel firewall-buttons"><button onClick={() => { setError(""); void monitor(pendingJob); }}>진행 상태 다시 확인</button></section>}
    {operation && <section className="panel scheduler-progress" aria-label="작업 진행상태" role="status" aria-live="polite" data-stage={operation.stage}>
      <b>{operation.operation === "configuration_refresh" ? "Configuration 최신화" : "Firewall Path 분석"} · {operation.message}</b>
      <span>{operation.firewall} {operation.entity} {operation.total > 0 ? `${operation.current} / ${operation.total}` : ""}</span>
      {(operation.scope_total || 0) > 0 && <span>주소 범위 검증 {operation.scope_current} / {operation.scope_total}</span>}
      {operation.scope_total ? <progress style={{ accentColor: "var(--accent)" }} aria-label="주소 범위 검증 진행률" value={operation.scope_current || 0} max={operation.scope_total} /> : operation.total > 0 ? <progress style={{ accentColor: "var(--accent)" }} aria-label="현재 단계 진행률" value={operation.current} max={operation.total} /> : operation.status === "running" && <progress style={{ accentColor: "var(--accent)" }} aria-label="처리 단계 진행 중" />}
      {operation.status === "running" && <small>마지막 상태 갱신 {Math.max(0, Math.floor((clock - Date.parse(operation.updated_at)) / 1000))}초 전</small>}
      {!loading && pendingJob && <button onClick={() => { setError(""); void monitor(pendingJob); }}>진행 상태 다시 확인</button>}
      {!refreshing && operation.operation === "configuration_refresh" && operation.status === "running" && <button onClick={() => setRefreshing(true)}>진행 상태 다시 확인</button>}
    </section>}
    {result && summary && <>
      {oneSided ? <section className="panel path-policy-summary"><div className="path-mode"><small>분석 유형</small><b data-mode={result.mode}>{result.mode === "SOURCE_REACHABILITY" ? "Source Only" : "Destination Only"}</b></div><div><h2>{result.mode === "SOURCE_REACHABILITY" ? `${result.summary.source}에서 접근 가능한 대상` : `${result.summary.destination}으로 접근 가능한 출발지`}</h2><small>Configuration 기준 접근 범위 · 관련 정책 {result.policyCount || 0}개</small>{result.summary.warnings?.[0] && <p className="path-snapshot-note">{result.summary.warnings[0]}</p>}</div><div className="path-counts"><b>총 {counts.ALL}개</b><span data-count="PASS">✓ 허용 {counts.PASS}</span><span data-count="BLOCK">✕ 차단 {counts.BLOCK}</span><span data-count="ATTENTION">⚠ 주의 {counts.ATTENTION}</span></div></section> : <section className="panel path-summary" aria-label="분석 결론"><div><b data-mode={result.mode || "PATH"}>{oneSided ? result.mode === "SOURCE_REACHABILITY" ? "Source Only" : "Destination Only" : "PATH"}</b><Badge status={summary.status} /><strong>{summary.source || source || "후보 Source"} → {summary.destination || destination || "후보 Destination"}</strong><span>{summary.service || `${protocol} / ${port || "ANY"}`}</span></div><div><b>{summary.blockedAt ? `${summary.blockedAt}에서 차단` : "판정 결과"}</b><strong>{summary.causeSummary || summary.primaryReason}</strong>{summary.matchedRule && <span>Matched Rule: {summary.matchedRule} · Action: {summary.action}</span>}{summary.ingressZone && <span>{summary.ingressZone} → {summary.egressZone}</span>}</div><div><b>Configuration 기준 분석</b>{summary.warnings?.slice(0, 3).map((warning, i) => <small key={i}>{warning}</small>)}</div></section>}
      {oneSided && <section className="path-result-list"><header className="path-result-heading"><div className="firewall-buttons">{([["ALL", "전체"], ["PASS", "허용"], ["BLOCK", "차단"], ["ATTENTION", "주의"]] as const).map(([key, label]) => <button key={key} aria-pressed={filter === key} onClick={() => { setFilter(key); setOpenedGroup(null); setSelected(null); }}>{label} {counts[key]}</button>)}</div></header>
        {!result.groups?.length && <section className="panel path-result-card"><Badge status={result.summary.status} /><p>{result.summary.primaryReason}</p></section>}
        {orderedGroups?.map(({ group, i }) => (filter === "ALL" || filter === group.status || filter === "ATTENTION" && !["PASS", "BLOCK"].includes(group.status)) && <section className="panel path-result-card" data-status={group.status} data-open={openedGroup === i} key={i}>
          <button className="path-card-toggle" aria-label={`경로 보기: ${group.label}`} aria-expanded={openedGroup === i} aria-controls={`path-card-${i}`} onClick={() => { const open = openedGroup !== i; setOpenedGroup(open ? i : null); if (open && group.results[0]) choose(group.results[0]); else setSelected(null); }}>
            <div className="path-card-identity"><span className="path-scope-icon" aria-hidden="true">{group.fqdns?.length ? "◎" : group.zone === "WAN" || group.label.startsWith("ANY") ? "◉" : "▥"}</span><div><h3>{group.label}</h3><small>{[...(group.networks || []), ...(group.fqdns || [])].join("; ") || group.zone}</small><p>관련 정책 {group.policyCount || group.relatedPolicies?.length || 0}개 · {group.relatedPolicies?.slice(0,2).map(item => item.rule).join("; ")}{(group.relatedPolicies?.length || 0) > 2 ? " …" : ""}</p></div></div><Badge status={group.status} /><MiniPath progress={group.miniPath || group.results[0]?.progress} sourceLabel={result.mode === "DESTINATION_EXPOSURE" ? group.label : undefined} destinationLabel={result.mode === "SOURCE_REACHABILITY" ? group.label : result.summary.destination} /><span aria-hidden="true">{openedGroup === i ? "▴" : "▾"}</span>
          </button>
          {openedGroup === i && <div className="path-card-expanded" id={`path-card-${i}`}><p>{group.reason}</p>{group.relatedPolicies?.length ? <details className="path-policy-names"><summary>관련 정책 {group.policyCount}개</summary><ul>{group.relatedPolicies.map(item => <li key={item.id}>{item.firewall} · {item.rule} · {item.action} · {item.service}</li>)}</ul></details> : null}{group.publication && <p>Published: {group.publication.publishedVia} · NAT: {group.publication.rule}</p>}{group.results.length > 1 && <label>{group.fqdns?.length ? "Resolve IP" : "분석할 Network"}<select aria-label={group.fqdns?.length ? "Resolve IP" : "분석할 Network"} value={group.results.findIndex(item => item === selected)} onChange={event => { const item = group.results[Number(event.target.value)]; if (item) choose(item); }}>{group.results.map((item, j) => <option value={j} key={j}>{item.target} · {labels[item.summary.status]}</option>)}</select></label>}{renderDetails()}</div>}
        </section>)}
      </section>}
      {result.resolvedResults && <section className="panel path-scope-list"><h2>Resolved IP별 결과 ({result.resolvedResults.length})</h2>{result.resolvedResults.map((item, i) => <button key={i} onClick={() => choose(item)} aria-pressed={selected === item}>{item.source} → {item.destination} · {labels[item.summary.status]}</button>)}</section>}
      {!oneSided && renderDetails()}
    </>}
  </>;
}
