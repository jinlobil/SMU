import { useSyncExternalStore } from "react";

export type TimelineEvent = { time: string; source: string; user: string; userId: string; dept: string; asset: string; event: string; direction: string; peer: string; summary: string; indicator: string; raw: Record<string, unknown> };
export type TimelineGroup = { bucket: string; source: string; event: string; count: number; items: TimelineEvent[] };
export type TimelineQuery = { user: string; keyword: string; sources: string[] };
export const timelineSources = ["Detection", "XDR", "Firewall", "Email", "Outbound Mail", "File"];
type TimelineState = TimelineQuery & { groups: TimelineGroup[]; totalEvents: number; totalGroups: number; dataSource: string; lastQuery: TimelineQuery | null; offset: number; loading: boolean; error: string };
let state: TimelineState = { user: "", keyword: "", sources: [...timelineSources], groups: [], totalEvents: 0, totalGroups: 0, dataSource: "", lastQuery: null, offset: 0, loading: false, error: "" };
const listeners = new Set<() => void>();
function update(patch: Partial<TimelineState>) {
  state = { ...state, ...patch };
  listeners.forEach(listener => listener());
}
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
const snapshot = () => state;
export const useTimelineSearch = () => useSyncExternalStore(subscribe, snapshot);
export function setTimelineFields(patch: Partial<TimelineQuery>) { update(patch); }

// Owned by this module, so SPA page unmounts neither cancel nor duplicate a query.
export async function searchTimeline(nextOffset = 0, append = false) {
  if (state.loading) return;
  const query = append && state.lastQuery ? state.lastQuery : { user: state.user, keyword: state.keyword, sources: [...state.sources] };
  update({ loading: true, error: "" });
  try {
    const params = new URLSearchParams({ user: query.user, keyword: query.keyword, sources: query.sources.join(","), offset: String(nextOffset), limit: "100" });
    const response = await fetch(`/api/timeline?${params}`);
    const payload = await response.json();
    if (!response.ok) throw new Error(payload?.error?.message || `HTTP ${response.status}`);
    update({ groups: append ? [...state.groups, ...payload.data.groups] : payload.data.groups, totalEvents: payload.data.pagination.totalEvents, totalGroups: payload.data.pagination.totalGroups, dataSource: payload.data.source, lastQuery: query, offset: nextOffset + payload.data.groups.length });
  } catch (reason) { update({ error: String(reason) }); }
  finally { update({ loading: false }); }
}
