import { MousePointerClick, ServerCrash } from "lucide-react";
import { useEffect, useState } from "react";
import { AlertView } from "./components/AlertView";
import { Header } from "./components/Header";
import { Inbox } from "./components/Inbox";
import { PasteAlertDialog } from "./components/PasteAlertDialog";
import { SidePanel } from "./components/SidePanel";
import { EmptyState, ErrorNote, Spinner } from "./components/ui";
import { useAlert, useAlerts } from "./lib/queries";
import { useHashRoute } from "./lib/useHashRoute";

function typingInField(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  return !!el && (el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName));
}

export default function App() {
  const [route, navigate] = useHashRoute();
  const [pasting, setPasting] = useState(false);
  const alerts = useAlerts();
  const detail = useAlert(route.alertId);

  // Open the first alert that needs attention when nothing is selected yet.
  useEffect(() => {
    if (route.alertId || !alerts.data?.length) return;
    const first =
      alerts.data.find((a) => a.status === "needs_review") ??
      alerts.data.find((a) => a.status === "new") ??
      alerts.data[0];
    if (first) navigate({ alertId: first.alert_id, runId: null });
  }, [alerts.data, route.alertId, navigate]);

  // Keyboard: J / K move through the queue, R runs triage on the open alert.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (pasting || e.ctrlKey || e.metaKey || e.altKey || typingInField(e.target)) return;
      const list = alerts.data ?? [];
      const i = list.findIndex((a) => a.alert_id === route.alertId);
      const key = e.key.toLowerCase();
      if (key === "j" || key === "k") {
        const next = list[Math.min(list.length - 1, Math.max(0, i + (key === "j" ? 1 : -1)))];
        if (next) navigate({ alertId: next.alert_id, runId: null });
      } else if (key === "r") {
        document.querySelector<HTMLButtonElement>("[data-run-button]:not(:disabled)")?.click();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [alerts.data, route.alertId, navigate, pasting]);

  return (
    <div className="flex h-full flex-col">
      <Header />
      {alerts.isError ? (
        <EmptyState icon={<ServerCrash className="h-5 w-5" />} title="Cannot reach the triage API">
          Start it with <code className="mono">python -m triage serve</code>, then reload.
        </EmptyState>
      ) : (
        <main className="grid min-h-0 flex-1 grid-cols-[15rem_minmax(0,1fr)] lg:grid-cols-[18rem_minmax(0,1fr)] xl:grid-cols-[19rem_minmax(0,1fr)_23rem]">
          <Inbox
            alerts={alerts.data}
            loading={alerts.isLoading}
            selectedId={route.alertId}
            onSelect={(alertId) => navigate({ alertId, runId: null })}
            onAdd={() => setPasting(true)}
          />
          {!route.alertId ? (
            <EmptyState icon={<MousePointerClick className="h-5 w-5" />} title="Select an alert" />
          ) : detail.isLoading ? (
            <div className="p-6">
              <Spinner label="Loading alert" />
            </div>
          ) : detail.isError || !detail.data ? (
            <div className="p-6">
              <ErrorNote error={detail.error ?? "Alert not found."} />
            </div>
          ) : (
            <>
              <AlertView
                detail={detail.data}
                runId={route.runId}
                footer={
                  <SidePanel
                    variant="inline"
                    detail={detail.data}
                    runId={route.runId}
                    onSelectRun={(runId) => navigate({ alertId: route.alertId, runId })}
                  />
                }
              />
              <div className="hidden min-h-0 xl:flex">
                <SidePanel
                  detail={detail.data}
                  runId={route.runId}
                  onSelectRun={(runId) => navigate({ alertId: route.alertId, runId })}
                />
              </div>
            </>
          )}
        </main>
      )}
      {pasting && (
        <PasteAlertDialog
          onClose={() => setPasting(false)}
          onCreated={(alertId) => {
            setPasting(false);
            navigate({ alertId, runId: null });
          }}
        />
      )}
    </div>
  );
}
