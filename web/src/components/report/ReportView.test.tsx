import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { report } from "../../test/fixtures";
import { ReportView } from "./ReportView";

it("shows verdict, severity, confidence, summary and warnings", () => {
  render(
    <ReportView
      report={report({ warnings: ["Possible prompt injection in alert field(s): http_user_agent."] })}
      alert={{ alert_id: "ALR-1001" }}
    />,
  );
  expect(screen.getByText("True positive")).toBeInTheDocument();
  expect(screen.getByText("high")).toBeInTheDocument();
  expect(screen.getByText("90%")).toBeInTheDocument();
  expect(screen.getByText(/Brute force then a successful login/)).toBeInTheDocument();
  expect(screen.getByText(/Possible prompt injection/)).toBeInTheDocument();
});

it("marks which indicators may leave the machine", () => {
  render(<ReportView report={report()} alert={{}} />);
  expect(screen.getByText("may be looked up")).toBeInTheDocument();
  expect(screen.getByText("never")).toBeInTheDocument();
  expect(screen.getByText(/abuse score 100/)).toBeInTheDocument();
});

it("switches tabs", async () => {
  const user = userEvent.setup();
  render(<ReportView report={report()} alert={{ alert_id: "ALR-1001", secret_field: "x" }} />);
  await user.click(screen.getByRole("tab", { name: /MITRE/ }));
  expect(screen.getByText("Brute Force: Password Guessing")).toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: /Agent trace/ }));
  expect(screen.getByText(/made no tool calls/)).toBeInTheDocument();
  await user.click(screen.getByRole("tab", { name: /Raw alert/ }));
  expect(screen.getByText(/secret_field/)).toBeInTheDocument();
});

it("shows the fallback banner when triage failed", () => {
  render(<ReportView report={report({ needs_human_review: true })} alert={{}} />);
  expect(screen.getByText(/Automated triage did not complete/)).toBeInTheDocument();
});

it("never renders raw HTML from the model-written ticket", async () => {
  const user = userEvent.setup();
  const evil = "## Ticket\n\n<img src=x onerror=alert(1)><script>alert(2)</script>\n\n**bold**";
  const { container } = render(<ReportView report={report({ ticket_markdown: evil })} alert={{}} />);
  await user.click(screen.getByRole("tab", { name: /Ticket/ }));
  expect(screen.getByText("bold").tagName).toBe("STRONG");
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("script")).toBeNull();
});

it("shows escalation reasons, the one-line rationale and resolved evidence", () => {
  render(
    <ReportView
      report={report({
        escalation_reasons: ["Enrichment incomplete: 203.0.113.45 (rate_limited)"],
      })}
      alert={{}}
    />,
  );
  expect(screen.getByLabelText("Escalated to a human")).toHaveTextContent("rate_limited");
  expect(screen.getByText("External IP brute-forced SSH and logged in.")).toBeInTheDocument();
  const evidence = screen.getByRole("list", { name: "Evidence" });
  expect(evidence).toHaveTextContent("indicator203.0.113.45AbuseIPDB score 100");
  expect(evidence).toHaveTextContent("alert fieldevents[2].command");
  expect(screen.getByText(/v2-pre · lookups by code/)).toBeInTheDocument();
});

it("marks MITRE techniques that are not in the bundled table", async () => {
  const user = userEvent.setup();
  render(
    <ReportView
      report={report({ mitre: [{ id: "T1050", name: "?", why: "x", verified: false }] })}
      alert={{}}
    />,
  );
  await user.click(screen.getByRole("tab", { name: /MITRE/ }));
  expect(screen.getByText("unverified")).toBeInTheDocument();
});

it("never renders HTML from attacker-controlled alert fields", async () => {
  const user = userEvent.setup();
  const evil = '<script>alert(1)</script><img src=x onerror="alert(2)">';
  const { container } = render(
    <ReportView
      report={report({
        evidence: [{ ref: "http_user_agent", finding: evil, kind: "alert_field" }],
        iocs: [{ type: "url", value: `http://x.test/${evil}`, external: true, enrichment: [] }],
      })}
      alert={{ alert_id: "ALR-X", http_user_agent: evil }}
    />,
  );
  await user.click(screen.getByRole("tab", { name: /Raw alert/ }));
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img")).toBeNull();
  expect(container.textContent).toContain("<script>alert(1)</script>"); // shown as text
});
