import { Route, Routes } from "react-router-dom";

import { EngagementLayout } from "../components/EngagementLayout";
import { Layout } from "../components/Layout";
import { RequireAuth } from "../components/RequireAuth";
import { AgentConfigurationPage } from "../pages/AgentConfigurationPage";
import { AgentRunsPage } from "../pages/AgentRunsPage";
import { AuditPage } from "../pages/AuditPage";
import { CollaborationPage } from "../pages/CollaborationPage";
import { ApprovalsPage } from "../pages/ApprovalsPage";
import { DashboardPage } from "../pages/DashboardPage";
import { EngagementDetailPage } from "../pages/EngagementDetailPage";
import { EngagementEditPage } from "../pages/EngagementEditPage";
import { EngagementNewPage } from "../pages/EngagementNewPage";
import { EngagementsPage } from "../pages/EngagementsPage";
import { EvidencePage } from "../pages/EvidencePage";
import { FindingsPage } from "../pages/FindingsPage";
import { InboxPage } from "../pages/InboxPage";
import { KnowledgePage } from "../pages/KnowledgePage";
import { LoginPage } from "../pages/LoginPage";
import { NotFoundPage } from "../pages/NotFoundPage";
import { ProviderDefaultsPage } from "../pages/ProviderDefaultsPage";
import { ReportsPage } from "../pages/ReportsPage";
import { ScopeEntriesPage } from "../pages/ScopeEntriesPage";
import { TargetsPage } from "../pages/TargetsPage";
import { TaskDetailPage } from "../pages/TaskDetailPage";
import { TrafficPage } from "../pages/TrafficPage";

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="engagements" element={<EngagementsPage />} />
          <Route
            path="settings/provider-defaults"
            element={<ProviderDefaultsPage />}
          />
          <Route path="engagements/new" element={<EngagementNewPage />} />
          <Route
            path="engagements/:slug/edit"
            element={<EngagementEditPage />}
          />
          <Route path="engagements/:slug" element={<EngagementLayout />}>
            <Route index element={<EngagementDetailPage />} />
            <Route path="scope" element={<ScopeEntriesPage />} />
            <Route path="tasks/:taskId" element={<TaskDetailPage />} />
            <Route path="targets" element={<TargetsPage />} />
            <Route path="evidence" element={<EvidencePage />} />
            <Route path="traffic" element={<TrafficPage />} />
            <Route path="findings" element={<FindingsPage />} />
            <Route path="reports" element={<ReportsPage />} />
            <Route path="knowledge" element={<KnowledgePage />} />
            <Route path="audit" element={<AuditPage />} />
            <Route path="approvals" element={<ApprovalsPage />} />
            <Route path="agent-runs" element={<AgentRunsPage />} />
            <Route path="collaboration" element={<CollaborationPage />} />
            <Route path="inbox" element={<InboxPage />} />
            <Route path="agent-config" element={<AgentConfigurationPage />} />
          </Route>
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  );
}
