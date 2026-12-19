import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { queryKeys } from "./useMetisQueries";

export type SocketStatus = "connecting" | "open" | "reconnecting" | "closed";

function websocketUrl(slug: string): string {
  const apiBase = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");
  const encodedSlug = encodeURIComponent(slug);
  if (/^https?:\/\//i.test(apiBase)) {
    return `${apiBase.replace(/^http/i, "ws")}/ws/engagements/${encodedSlug}/`;
  }
  const scheme = window.location.protocol === "https:" ? "wss" : "ws";
  return `${scheme}://${window.location.host}/ws/engagements/${encodedSlug}/`;
}

/**
 * Session-authenticated WebSocket notifications for one engagement.
 *
 * Messages are transient: durable state is always recovered through the REST
 * API. On reconnect, persisted event/task/audit queries are invalidated so the
 * UI catches up from the API (AGENTS.md §3.3, §5.3).
 */
export function useEngagementSocket(slug: string) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<SocketStatus>("connecting");
  const [liveNotice, setLiveNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!slug || typeof WebSocket === "undefined") {
      return;
    }

    let disposed = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    function refreshPersistedState() {
      void queryClient.invalidateQueries({ queryKey: queryKeys.events(slug) });
      void queryClient.invalidateQueries({ queryKey: ["engagements", slug, "tasks"] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.auditEvents(slug) });
    }

    function connect(isReconnect: boolean) {
      if (disposed) {
        return;
      }
      if (isReconnect) {
        setStatus("reconnecting");
      }
      try {
        socket = new WebSocket(websocketUrl(slug));
      } catch {
        setStatus("closed");
        return;
      }
      socket.onopen = () => {
        if (disposed) {
          return;
        }
        const wasReconnect = attempt > 0 || isReconnect;
        attempt = 0;
        setStatus("open");
        if (wasReconnect) {
          refreshPersistedState();
          setLiveNotice("Reconnected — refreshed persisted engagement state.");
        }
      };
      socket.onmessage = (message) => {
        if (disposed || typeof message.data !== "string") {
          return;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(message.data);
        } catch {
          return;
        }
        if (!parsed || typeof parsed !== "object") {
          return;
        }
        const payload = parsed as Record<string, unknown>;
        if (payload.type === "connection.ready") {
          refreshPersistedState();
        } else if (payload.type === "event") {
          refreshPersistedState();
          const event = payload.event as Record<string, unknown> | undefined;
          const eventType =
            event && typeof event.event_type === "string"
              ? event.event_type
              : "update";
          setLiveNotice(`Received live ${eventType} notification.`);
        }
      };
      socket.onerror = () => {
        // onclose handles reconnect/backoff.
      };
      socket.onclose = (event) => {
        socket = null;
        if (disposed) {
          return;
        }
        if (event.code === 4401 || event.code === 4404) {
          setStatus("closed");
          return;
        }
        attempt += 1;
        setStatus("reconnecting");
        const delay = Math.min(30_000, 1000 * 2 ** Math.min(attempt - 1, 5));
        reconnectTimer = setTimeout(() => connect(true), delay);
      };
    }

    connect(false);

    return () => {
      disposed = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
      }
      if (socket) {
        socket.onclose = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onopen = null;
        socket.close();
      }
    };
  }, [queryClient, slug]);

  const effectiveStatus: SocketStatus =
    !slug || typeof WebSocket === "undefined" ? "closed" : status;

  return {
    status: effectiveStatus,
    liveNotice,
    dismissNotice: () => setLiveNotice(null),
  };
}
