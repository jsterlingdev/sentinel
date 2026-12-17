import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { Layout } from "./components/Layout";
import { Loading } from "./components/ui";
import { AuthProvider, useAuth } from "./lib/auth";
import { DemoFilterContext, useDemoFilterState } from "./lib/hooks";
import { LiveProvider } from "./lib/live";
import { AlertDetailPage, AlertsPage } from "./pages/Alerts";
import { AssistantPage } from "./pages/Assistant";
import { AuditPage } from "./pages/Audit";
import { AutomationPage } from "./pages/Automation";
import { EndpointDetailPage } from "./pages/EndpointDetail";
import { EndpointsPage } from "./pages/Endpoints";
import { EventsPage } from "./pages/Events";
import { FimPage } from "./pages/Fim";
import { IncidentDetailPage } from "./pages/IncidentDetail";
import { IncidentsPage } from "./pages/Incidents";
import { LoginPage } from "./pages/Login";
import { NetworkPage } from "./pages/Network";
import { OverviewPage } from "./pages/Overview";
import { ReportsPage } from "./pages/Reports";
import { RulesPage } from "./pages/Rules";
import { SettingsPage } from "./pages/Settings";

function Shell() {
  const { user, ready } = useAuth();
  const demoState = useDemoFilterState();
  if (!ready) return <Loading label="Starting…" />;
  if (!user) return <LoginPage />;
  return (
    <DemoFilterContext.Provider value={demoState}>
      <LiveProvider enabled>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<OverviewPage />} />
            <Route path="events" element={<EventsPage />} />
            <Route path="endpoints" element={<EndpointsPage />} />
            <Route path="endpoints/:id" element={<EndpointDetailPage />} />
            <Route path="network" element={<NetworkPage />} />
            <Route path="fim" element={<FimPage />} />
            <Route path="alerts" element={<AlertsPage />} />
            <Route path="alerts/:id" element={<AlertDetailPage />} />
            <Route path="incidents" element={<IncidentsPage />} />
            <Route path="incidents/:id" element={<IncidentDetailPage />} />
            <Route path="automation" element={<AutomationPage />} />
            <Route path="reports" element={<ReportsPage />} />
            <Route path="assistant" element={<AssistantPage />} />
            <Route path="rules" element={<RulesPage />} />
            <Route path="audit" element={<AuditPage />} />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </LiveProvider>
    </DemoFilterContext.Provider>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Shell />
      </AuthProvider>
    </BrowserRouter>
  );
}
