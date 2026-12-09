import { useEffect, useReducer, useRef } from "react";
import { api } from "../api/client";
import type { RunEvent, ToolCallRecord, TriageReport } from "../api/types";

export interface LiveRun {
  phase: "connecting" | "queued" | "running" | "done" | "error";
  model: string | null;
  steps: ToolCallRecord[];
  llmCalls: number;
  thinking: boolean;
  retry: string | null;
  error: string | null;
  report: TriageReport | null;
}

export const initialLiveRun: LiveRun = {
  phase: "connecting",
  model: null,
  steps: [],
  llmCalls: 0,
  thinking: false,
  retry: null,
  error: null,
  report: null,
};

/** Pure reducer: easy to test, and replaying the same events always gives the same view. */
export function liveRunReducer(state: LiveRun, event: RunEvent | { type: "reset" }): LiveRun {
  switch (event.type) {
    case "reset":
      return initialLiveRun;
    case "status":
      return { ...state, phase: event.status, model: event.model ?? state.model };
    case "model":
      return { ...state, model: event.model };
    case "llm_call":
      return { ...state, phase: "running", thinking: true, llmCalls: state.llmCalls + 1 };
    case "tool_call":
      if (state.steps.some((s) => s.step === event.record.step)) return state; // never duplicate
      return { ...state, thinking: false, steps: [...state.steps, event.record] };
    case "retry":
      return { ...state, retry: event.reason, thinking: true };
    case "done":
      return { ...state, phase: "done", thinking: false, report: event.report };
    case "error":
      return { ...state, phase: "error", thinking: false, error: event.message };
  }
}

const EVENT_TYPES = ["status", "model", "llm_call", "tool_call", "retry", "done"] as const;

/**
 * Follow a run live over Server-Sent Events. The browser's EventSource reconnects on its
 * own and sends Last-Event-ID, which the API uses to resume without repeating steps.
 */
export function useRunEvents(runId: string | null, onFinish?: () => void): LiveRun | null {
  const [state, dispatch] = useReducer(liveRunReducer, initialLiveRun);
  const finish = useRef(onFinish);
  finish.current = onFinish;

  useEffect(() => {
    if (!runId) return;
    dispatch({ type: "reset" });
    const source = new EventSource(api.eventsUrl(runId));
    let closed = false;
    const end = () => {
      if (closed) return;
      closed = true;
      source.close();
      finish.current?.();
    };

    const onEvent = (e: MessageEvent<string>) => {
      const event = JSON.parse(e.data) as RunEvent;
      dispatch(event);
      if (event.type === "done") end();
    };
    for (const type of EVENT_TYPES) source.addEventListener(type, onEvent as EventListener);

    // "error" is both our server's event name and EventSource's connection-error event.
    source.addEventListener("error", (e) => {
      if (e instanceof MessageEvent && typeof e.data === "string" && e.data) {
        dispatch(JSON.parse(e.data) as RunEvent);
        end();
      } else if (source.readyState === EventSource.CLOSED) {
        dispatch({ seq: -1, type: "error", message: "Lost connection to the triage API." });
        end();
      } // otherwise the browser is reconnecting by itself
    });

    return () => {
      closed = true;
      source.close();
    };
  }, [runId]);

  return runId ? state : null;
}
