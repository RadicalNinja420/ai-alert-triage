import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { summary } from "../test/fixtures";
import { Inbox } from "./Inbox";

const alerts = [
  summary({ alert_id: "ALR-1001", status: "needs_review", pending_actions: 2,
    latest_run: { run_id: "r1", created_at: "", model: "m", mock_mode: true,
      verdict: "true_positive", severity: "high", needs_review: false } }),
  summary({ alert_id: "ALR-1005", rule_name: "Horizontal port scan detected", status: "new" }),
  summary({ alert_id: "ALR-1007", rule_name: "Multiple failed logins", status: "closed" }),
];

function setup(selectedId: string | null = null) {
  const onSelect = vi.fn();
  render(<Inbox alerts={alerts} loading={false} selectedId={selectedId} onSelect={onSelect} />);
  const list = screen.getByRole("list", { name: "Alerts" });
  return { onSelect, list, user: userEvent.setup() };
}

it("shows every alert with status, verdict and pending count", () => {
  const { list } = setup();
  expect(within(list).getAllByRole("button")).toHaveLength(3);
  expect(within(list).getByText("Needs review")).toBeInTheDocument();
  expect(within(list).getByText("True positive")).toBeInTheDocument();
  expect(within(list).getByText("2 pending")).toBeInTheDocument();
});

it("filters by status with counts", async () => {
  const { list, user } = setup();
  await user.click(screen.getByRole("tab", { name: /New/ }));
  expect(within(list).getAllByRole("button")).toHaveLength(1);
  expect(within(list).getByText("ALR-1005")).toBeInTheDocument();
  expect(screen.getByRole("tab", { name: /Closed/ })).toHaveTextContent("1");
});

it("searches by ID or rule name", async () => {
  const { list, user } = setup();
  await user.type(screen.getByLabelText("Search alerts"), "port scan");
  expect(within(list).getAllByRole("button")).toHaveLength(1);
  await user.clear(screen.getByLabelText("Search alerts"));
  await user.type(screen.getByLabelText("Search alerts"), "nothing-matches");
  expect(screen.getByText("Nothing here")).toBeInTheDocument();
});

it("selects an alert and marks the current one", async () => {
  const { list, onSelect, user } = setup("ALR-1007");
  expect(within(list).getByText("ALR-1007").closest("button")).toHaveAttribute("aria-current", "true");
  await user.click(within(list).getByText("ALR-1005"));
  expect(onSelect).toHaveBeenCalledWith("ALR-1005");
});
