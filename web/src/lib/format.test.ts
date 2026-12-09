import { relativeTime, riskOf, severityRank, summariseResult } from "./format";
import { parseHash, toHash } from "./useHashRoute";

describe("relativeTime", () => {
  const now = new Date("2026-12-09T12:00:00Z");
  it.each([
    ["2026-12-09T11:59:30Z", "just now"],
    ["2026-12-09T11:45:00Z", "15m ago"],
    ["2026-12-09T09:00:00Z", "3h ago"],
    ["2026-12-07T12:00:00Z", "2d ago"],
  ])("%s -> %s", (iso, expected) => {
    expect(relativeTime(iso, now)).toBe(expected);
  });
  it("returns unparseable input unchanged", () => {
    expect(relativeTime("not a date", now)).toBe("not a date");
  });
});

describe("tool result helpers", () => {
  it("summarises and scores an IP reputation", () => {
    const r = {
      kind: "ip_reputation" as const,
      source: "mock",
      cached: false,
      ip: "203.0.113.45",
      abuse_confidence_score: 87,
      country_code: "RU",
      isp: "Example",
      usage_type: null,
      total_reports: 164,
      last_reported_at: null,
      is_tor: false,
    };
    expect(summariseResult(r)).toBe("abuse score 87, 164 reports, RU, Example");
    expect(riskOf(r)).toBe("high");
    expect(riskOf({ ...r, abuse_confidence_score: 0 })).toBe("low");
  });

  it("summarises errors", () => {
    expect(
      summariseResult({
        kind: "error",
        source: "local",
        cached: false,
        tool: "check_ip_reputation",
        indicator: "10.0.0.1",
        error_type: "skipped_internal",
        message: "Private IP",
        retry_after_seconds: null,
      }),
    ).toBe("skipped_internal: Private IP");
  });

  it("ranks severities", () => {
    expect(severityRank("critical")).toBeGreaterThan(severityRank("high"));
    expect(severityRank("bogus")).toBe(-1);
  });
});

describe("hash routing", () => {
  it("round-trips alert and run", () => {
    const route = { alertId: "ALR-1003", runId: "abc123" };
    expect(parseHash(toHash(route))).toEqual(route);
  });
  it("handles empty and unknown hashes", () => {
    expect(parseHash("")).toEqual({ alertId: null, runId: null });
    expect(parseHash("#/settings")).toEqual({ alertId: null, runId: null });
    expect(toHash({ alertId: null, runId: null })).toBe("#/");
  });
});
