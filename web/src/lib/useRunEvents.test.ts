import { act, renderHook } from "@testing-library/react";
import type { RunEvent, ToolCallRecord } from "../api/types";
import { report } from "../test/fixtures";
import { initialLiveRun, liveRunReducer, useRunEvents } from "./useRunEvents";

const step = (n: number): ToolCallRecord => ({
  step: n,
  tool: "check_ip_reputation",
  arguments: { ip: "203.0.113.45" },
  result: {
    kind: "ip_reputation",
    source: "mock",
    cached: false,
    ip: "203.0.113.45",
    abuse_confidence_score: 100,
    country_code: "NL",
    isp: "x",
    usage_type: null,
    total_reports: 1,
    last_reported_at: null,
    is_tor: false,
  },
  ok: true,
  cached: false,
  duration_ms: 3,
  by: "model",
});

describe("liveRunReducer", () => {
  it("follows a run from queued to done", () => {
    const events: RunEvent[] = [
      { seq: 0, type: "status", status: "queued" },
      { seq: 1, type: "status", status: "running", model: "qwen3:1.7b" },
      { seq: 2, type: "llm_call", purpose: "investigate", tools_offered: true },
      { seq: 3, type: "tool_call", record: step(1) },
      { seq: 4, type: "llm_call", purpose: "investigate", tools_offered: true },
    ];
    const s = events.reduce(liveRunReducer, initialLiveRun);
    expect(s.phase).toBe("running");
    expect(s.model).toBe("qwen3:1.7b");
    expect(s.steps).toHaveLength(1);
    expect(s.thinking).toBe(true);
    expect(s.llmCalls).toBe(2);
    const done = liveRunReducer(s, { seq: 5, type: "done", report: report() });
    expect(done.phase).toBe("done");
    expect(done.thinking).toBe(false);
  });

  it("never shows the same step twice (e.g. after a reconnect)", () => {
    let s = liveRunReducer(initialLiveRun, { seq: 3, type: "tool_call", record: step(1) });
    s = liveRunReducer(s, { seq: 3, type: "tool_call", record: step(1) });
    expect(s.steps).toHaveLength(1);
  });

  it("records retries and errors", () => {
    let s = liveRunReducer(initialLiveRun, { seq: 1, type: "retry", reason: "verdict: bad" });
    expect(s.retry).toBe("verdict: bad");
    s = liveRunReducer(s, { seq: 2, type: "error", message: "boom" });
    expect(s.phase).toBe("error");
    expect(s.error).toBe("boom");
  });
});

// ------------------------------------------------------------- EventSource fake

class FakeEventSource {
  static CLOSED = 2;
  static last: FakeEventSource;
  readyState = 1;
  listeners = new Map<string, ((e: Event) => void)[]>();
  closed = false;
  constructor(readonly url: string) {
    FakeEventSource.last = this;
  }
  addEventListener(type: string, fn: (e: Event) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  emit(type: string, data?: unknown) {
    const e = data === undefined ? new Event(type) : new MessageEvent(type, { data: JSON.stringify(data) });
    for (const fn of this.listeners.get(type) ?? []) fn(e);
  }
}

describe("useRunEvents", () => {
  beforeEach(() => vi.stubGlobal("EventSource", FakeEventSource));
  afterEach(() => vi.unstubAllGlobals());

  it("streams events, then closes and calls onFinish when the run is done", () => {
    const onFinish = vi.fn();
    const { result } = renderHook(() => useRunEvents("run1", onFinish));
    const es = FakeEventSource.last;
    expect(es.url).toBe("/api/runs/run1/events");

    act(() => es.emit("tool_call", { seq: 3, type: "tool_call", record: step(1) }));
    expect(result.current?.steps).toHaveLength(1);

    act(() => es.emit("done", { seq: 9, type: "done", report: report() }));
    expect(result.current?.phase).toBe("done");
    expect(es.closed).toBe(true);
    expect(onFinish).toHaveBeenCalledTimes(1);
  });

  it("tells a server 'error' event apart from a connection hiccup", () => {
    const onFinish = vi.fn();
    const { result } = renderHook(() => useRunEvents("run2", onFinish));
    const es = FakeEventSource.last;

    act(() => es.emit("error")); // connection blip while open: browser reconnects
    expect(result.current?.phase).toBe("connecting");
    expect(onFinish).not.toHaveBeenCalled();

    act(() => es.emit("error", { seq: 4, type: "error", message: "RuntimeError: x" }));
    expect(result.current?.phase).toBe("error");
    expect(result.current?.error).toBe("RuntimeError: x");
    expect(onFinish).toHaveBeenCalledTimes(1);
  });

  it("does nothing without a run", () => {
    const { result } = renderHook(() => useRunEvents(null));
    expect(result.current).toBeNull();
  });
});
