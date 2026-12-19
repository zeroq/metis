import { Route, Routes } from "react-router-dom";

import { Layout } from "../components/Layout";
import { RequireAuth } from "../components/RequireAuth";
import { DashboardPage } from "../pages/DashboardPage";
import { EngagementDetailPage } from "../pages/EngagementDetailPage";
import { EngagementEditPage } from "../pages/EngagementEditPage";
import { EngagementNewPage } from "../pages/EngagementNewPage";
import { EngagementsPage } from "../pages/EngagementsPage";
import { LoginPage } from "../pages/LoginPage";
import { NotFoundPage } from "../pages/NotFoundPage";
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
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  );
}
