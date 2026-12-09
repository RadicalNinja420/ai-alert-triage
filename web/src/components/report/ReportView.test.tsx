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
