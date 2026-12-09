import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: {
    // Local app: keep polling in background tabs (a run may finish while you look elsewhere)
    // and refresh as soon as the tab is focused again.
    queries: { retry: 1, refetchOnWindowFocus: true, refetchIntervalInBackground: true },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>
  </StrictMode>,
);
