import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { AlertDetail, Decisions } from "../api/types";
import { setAnalyst } from "../lib/analyst";
import { report, summary } from "../test/fixtures";
import { checkAlertJson } from "./PasteAlertDialog";
import { SidePanel } from "./SidePanel";

const RUN = "abc123def4567890";

function detail(overrides: Partial<AlertDetail["summary"]> = {}): AlertDetail {
  const latest = {
    run_id: RUN,
    created_at: "2026-12-09T10:00:00Z",
    model: "qwen3:1.7b",
    mock_mode: true,
    verdict: "true_positive" as const,
    severity: "high" as const,
    needs_review: false,
  };
  return {
    summary: summary({ status: "needs_review", latest_run: latest, pending_actions: 2, ...overrides }),
    alert: {},
    runs: [latest],
  };
}

/** A tiny fake of the API that records every request. */
function mockApi(decisions: Decisions = {}) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const twoActions = report({
    recommended_actions: [
      { action: "block_ip", target: "203.0.113.45", reason: "Attacker" },
      { action: "isolate_host", target: "web-prod-01", reason: "Compromised" },
    ],
  });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
      if (url.endsWith(`/runs/${RUN}`)) return json({ run_id: RUN, alert_id: "ALR-1001", status: "done", error: null, report: twoActions });
      if (url.endsWith("/decisions") && init?.method === "POST") {
        const body = JSON.parse(String(init.body));
        decisions[String(body.action_index)] = {
          run_id: RUN, alert_id: "ALR-1001", action_index: body.action_index,
          action: twoActions.recommended_actions[body.action_index]!, decision: body.decision,
          note: body.note, analyst: body.analyst, decided_at: "2026-12-09T10:05:00Z",
        };
        return json(decisions);
      }
      if (url.endsWith("/decisions")) return json(decisions);
      if (url.includes("/audit")) return json([]);
      return new Response("{}", { status: 404 });
    }),
  );
  return calls;
}

function renderPanel(d = detail()) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <SidePanel detail={d} runId={null} onSelectRun={() => {}} />
    </QueryClientProvider>,
  );
}

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

it("locks decisions until the analyst has entered a name", async () => {
  mockApi();
  renderPanel();
  const card = await screen.findByLabelText("Block IP 203.0.113.45");
  expect(within(card).getByRole("button", { name: /Approve/ })).toBeDisabled();
  expect(within(card).getByText(/Enter your analyst name/)).toBeInTheDocument();
});

it("records an approval with analyst, note and the CSRF header", async () => {
  const calls = mockApi();
  setAnalyst("r.analyst");
  const user = userEvent.setup();
  renderPanel();

  const card = await screen.findByLabelText("Block IP 203.0.113.45");
  await user.click(within(card).getByRole("button", { name: "Add a note" }));
  await user.type(within(card).getByLabelText("Decision note"), "Confirmed malicious");
  await user.click(within(card).getByRole("button", { name: /Approve/ }));

  await waitFor(() => expect(within(card).getByText("Approved")).toBeInTheDocument());
  const post = calls.find((c) => c.init?.method === "POST")!;
  expect(post.url).toBe(`/api/runs/${RUN}/decisions`);
  expect(new Headers(post.init!.headers).get("X-Triage-Client")).toBe("web");
  expect(JSON.parse(String(post.init!.body))).toEqual({
    action_index: 0,
    decision: "approved",
    note: "Confirmed malicious",
    analyst: "r.analyst",
  });
  expect(screen.getByText("1/2 decided")).toBeInTheDocument();
});

it("only allows closing once every action is decided", async () => {
  mockApi();
  setAnalyst("r.analyst");
  renderPanel();
  const close = await screen.findByRole("button", { name: /Mark reviewed/ });
  expect(close).toBeDisabled();
  expect(screen.getByText(/Decide the 2 pending actions first/)).toBeInTheDocument();
});

it("shows who closed a reviewed alert", async () => {
  mockApi({});
  renderPanel(
    detail({
      status: "closed",
      review: { run_id: RUN, analyst: "lead", note: "FP, tuned rule", reviewed_at: "2026-12-09T11:00:00Z" },
    }),
  );
  expect(await screen.findByText("Reviewed and closed")).toBeInTheDocument();
  expect(screen.getByText(/FP, tuned rule/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Mark reviewed/ })).toBeNull();
  expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull(); // decisions are final
  expect(screen.getByText(/these decisions are final/)).toBeInTheDocument();
});

describe("checkAlertJson", () => {
  it("accepts a minimal alert", () => {
    const ok = checkAlertJson('{"alert_id":"A","rule_name":"r","timestamp":"t","source":"s"}');
    expect(ok.alert?.alert_id).toBe("A");
  });
  it.each([
    ["{oops", /Not valid JSON/],
    ["[1,2]", /must be a JSON object/],
    ['{"alert_id":"A"}', /Missing text fields: rule_name, timestamp, source/],
  ])("rejects %s", (text, message) => {
    expect(checkAlertJson(text).error).toMatch(message);
  });
});
