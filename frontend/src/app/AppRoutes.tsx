import { Route, Routes } from "react-router-dom";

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
import { ReportsPage } from "../pages/ReportsPage";
import { TargetsPage } from "../pages/TargetsPage";
import { TaskDetailPage } from "../pages/TaskDetailPage";

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="engagements" element={<EngagementsPage />} />
          <Route path="engagements/new" element={<EngagementNewPage />} />
          <Route
            path="engagements/:slug/edit"
            element={<EngagementEditPage />}
          />
          <Route path="engagements/:slug" element={<EngagementDetailPage />} />
          <Route
            path="engagements/:slug/tasks/:taskId"
            element={<TaskDetailPage />}
          />
          <Route
            path="engagements/:slug/targets"
            element={<TargetsPage />}
          />
          <Route
            path="engagements/:slug/evidence"
            element={<EvidencePage />}
          />
          <Route
            path="engagements/:slug/findings"
            element={<FindingsPage />}
          />
          <Route
            path="engagements/:slug/reports"
            element={<ReportsPage />}
          />
          <Route
            path="engagements/:slug/knowledge"
            element={<KnowledgePage />}
          />
          <Route
            path="engagements/:slug/audit"
            element={<AuditPage />}
          />
          <Route
            path="engagements/:slug/approvals"
            element={<ApprovalsPage />}
          />
          <Route
            path="engagements/:slug/agent-runs"
            element={<AgentRunsPage />}
          />
          <Route
            path="engagements/:slug/collaboration"
            element={<CollaborationPage />}
          />
          <Route
            path="engagements/:slug/inbox"
            element={<InboxPage />}
          />
          <Route
            path="engagements/:slug/agent-config"
            element={<AgentConfigurationPage />}
          />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  );
}
