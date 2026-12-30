import { useCallback, useEffect, useState } from "preact/hooks";
import { api, setCsrfToken } from "./api";
import { ApplyModal } from "./components/ApplyModal";
import { CommandPalette } from "./components/CommandPalette";
import { ConfirmModal } from "./components/ConfirmModal";
import { InboundModal } from "./components/InboundModal";
import { Layout } from "./components/Layout";
import { LoginView } from "./components/LoginView";
import { UserDrawer } from "./components/UserDrawer";
import type {
  AuthState,
  InboundRecord,
  NodeRecord,
  OverviewResponse,
  PendingResponse,
  SchemasResponse,
  SectionId,
  SystemTab,
  UserRecord,
} from "./types";
import { InboundsView } from "./views/InboundsView";
import { OverviewView } from "./views/OverviewView";
import { RoutingView } from "./views/RoutingView";
import { ServersView } from "./views/ServersView";
import { SystemView } from "./views/SystemView";
import { UsersView } from "./views/UsersView";

interface ConfirmState {
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
}

export function App() {
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [section, setSection] = useState<SectionId>("overview");
  const [sysTab, setSysTab] = useState<SystemTab>("security");
  const [selectedNode, setSelectedNode] = useState("all");
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    localStorage.getItem("hydra_theme") === "dark" ? "dark" : "light",
  );
  const [privacy, setPrivacy] = useState(false);
  const [mobOpen, setMobOpen] = useState(false);

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [inbounds, setInbounds] = useState<InboundRecord[]>([]);
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [schemas, setSchemas] = useState<SchemasResponse>({
    protocols: [],
    decoy_themes: [],
    awg_strategies: [],
    awg_carriers: [],
  });
  const [pending, setPending] = useState<PendingResponse>({ count: 0, items: [] });

  const [inboundModal, setInboundModal] = useState<{ open: boolean; editing: InboundRecord | null }>({
    open: false,
    editing: null,
  });
  const [drawerUserId, setDrawerUserId] = useState<string | null>(null);
  const [showApply, setShowApply] = useState(false);
  const [showCmdK, setShowCmdK] = useState(false);
  const [confirmState, setConfirmState] = useState<ConfirmState | null>(null);
  const [toasts, setToasts] = useState<Array<{ id: number; msg: string }>>([]);

  const toast = useCallback((msg: string) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-3), { id, msg }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
  }, []);

  const askConfirm = useCallback((cfg: ConfirmState) => {
    setConfirmState(cfg);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    localStorage.setItem("hydra_theme", theme);
  }, [theme]);

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        setShowCmdK((prev) => !prev);
      } else if (ev.key === "Escape") {
        if (confirmState) {
          setConfirmState(null);
          return;
        }
        setShowCmdK(false);
        setInboundModal({ open: false, editing: null });
        setDrawerUserId(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [confirmState]);

  const refreshPending = useCallback(async () => {
    const res = await api<PendingResponse>("./api/pending");
    setPending(res);
  }, []);

  const refreshData = useCallback(async (nodeFilter = selectedNode) => {
    const [ov, ibs, usrs, sch, nds, pnd] = await Promise.all([
      api<OverviewResponse>(`./api/overview?node_id=${encodeURIComponent(nodeFilter)}`),
      api<{ inbounds: InboundRecord[] }>(`./api/inbounds?node_id=${encodeURIComponent(nodeFilter)}`),
      api<{ users: UserRecord[] }>("./api/users"),
      api<SchemasResponse>("./api/inbounds/schemas"),
      api<{ nodes: NodeRecord[] }>("./api/nodes"),
      api<PendingResponse>("./api/pending"),
    ]);
    setOverview(ov);
    setInbounds(ibs.inbounds);
    setUsers(usrs.users);
    setSchemas(sch);
    setNodes(nds.nodes);
    setPending(pnd);
  }, [selectedNode]);

  useEffect(() => {
    api<AuthState>("./api/auth/me")
      .then((res) => {
        setCsrfToken(res.csrf_token);
        setAuth(res);
        if (res.authenticated) void refreshData();
      })
      .catch(() => {
        setAuth({ authenticated: false, setup_required: false, totp_enabled: false });
      });
  }, []);

  useEffect(() => {
    if (auth?.authenticated) void refreshData(selectedNode);
  }, [selectedNode]);

  useEffect(() => {
    if (!auth?.authenticated) return;
    const paused = inboundModal.open || drawerUserId !== null || showApply || showCmdK || confirmState !== null;
    if (paused) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        void refreshData(selectedNode);
      }
    }, 15000);
    return () => window.clearInterval(timer);
  }, [auth?.authenticated, selectedNode, inboundModal.open, drawerUserId, showApply, showCmdK, confirmState, refreshData]);

  async function handleLogout() {
    try {
      await api("./api/auth/logout", { method: "POST", body: {} });
    } catch {
      // ignore
    }
    setCsrfToken("");
    setAuth({ authenticated: false, setup_required: false, totp_enabled: auth?.totp_enabled || false });
  }

  function handleNavigate(sec: SectionId, tab?: SystemTab) {
    setSection(sec);
    if (tab) setSysTab(tab);
  }

  function handleApplied() {
    void refreshData();
    api<AuthState>("./api/auth/me")
      .then((res) => {
        if (res.csrf_token) setCsrfToken(res.csrf_token);
        setAuth(res);
      })
      .catch(() => {
        // ignore transient refresh failure
      });
  }

  if (!auth) {
    return (
      <div class="login-shell">
        <div class="mono muted">Загрузка...</div>
      </div>
    );
  }

  if (!auth.authenticated) {
    return (
      <LoginView
        setupRequired={auth.setup_required}
        totpEnabled={auth.totp_enabled}
        onSuccess={(next) => {
          setCsrfToken(next.csrf_token);
          setAuth(next);
          void refreshData();
        }}
      />
    );
  }

  return (
    <Layout
      section={section}
      onSelectSection={(id) => setSection(id)}
      nodes={nodes}
      selectedNode={selectedNode}
      onSelectNode={setSelectedNode}
      counts={{
        inbounds: inbounds.length,
        users: users.length,
        servers: nodes.length,
      }}
      coreStatus={overview?.core_status || "unknown"}
      theme={theme}
      onSetTheme={setTheme}
      privacy={privacy}
      onTogglePrivacy={() => setPrivacy((p) => !p)}
      pendingCount={pending.count}
      onOpenApply={() => setShowApply(true)}
      onOpenCmdK={() => setShowCmdK(true)}
      onLogout={() => void handleLogout()}
      mobOpen={mobOpen}
      onToggleMob={setMobOpen}
    >
      {section === "overview" && overview && (
        <OverviewView
          overview={overview}
          selectedNode={selectedNode}
          privacy={privacy}
          onEditInbound={(ib) => setInboundModal({ open: true, editing: ib })}
          onNavigate={handleNavigate}
          toast={toast}
        />
      )}

      {section === "inbounds" && (
        <InboundsView
          inbounds={inbounds}
          schemas={schemas}
          privacy={privacy}
          onAdd={() => setInboundModal({ open: true, editing: null })}
          onEdit={(ib) => setInboundModal({ open: true, editing: ib })}
          onChanged={() => void refreshData()}
          askConfirm={askConfirm}
          toast={toast}
        />
      )}

      {section === "users" && (
        <UsersView
          users={users}
          onOpenUser={(uid) => setDrawerUserId(uid)}
          onChanged={() => void refreshData()}
          askConfirm={askConfirm}
          toast={toast}
        />
      )}

      {section === "routing" && (
        <RoutingView
          onPendingChange={() => void refreshPending()}
          askConfirm={askConfirm}
          toast={toast}
        />
      )}

      {section === "servers" && (
        <ServersView
          privacy={privacy}
          onNodesChanged={() => void refreshData()}
          onPendingChange={() => void refreshPending()}
          askConfirm={askConfirm}
          toast={toast}
        />
      )}

      {section === "system" && (
        <SystemView
          tab={sysTab}
          onSelectTab={setSysTab}
          onPendingChange={() => void refreshPending()}
          askConfirm={askConfirm}
          toast={toast}
        />
      )}

      {inboundModal.open && (
        <InboundModal
          editing={inboundModal.editing}
          schemas={schemas}
          nodes={nodes}
          defaultNodeId={selectedNode}
          onClose={() => setInboundModal({ open: false, editing: null })}
          onSaved={() => void refreshData()}
          toast={toast}
        />
      )}

      {drawerUserId && (
        <UserDrawer
          userId={drawerUserId}
          inbounds={inbounds}
          privacy={privacy}
          onClose={() => setDrawerUserId(null)}
          onChanged={() => void refreshData()}
          onNavigate={handleNavigate}
          askConfirm={askConfirm}
          toast={toast}
        />
      )}

      {showApply && (
        <ApplyModal
          pending={pending}
          nodes={nodes}
          selectedNode={selectedNode}
          onClose={() => setShowApply(false)}
          onApplied={handleApplied}
        />
      )}

      {showCmdK && (
        <CommandPalette
          inbounds={inbounds}
          users={users}
          onClose={() => setShowCmdK(false)}
          onNavigate={handleNavigate}
          onEditInbound={(ib) => setInboundModal({ open: true, editing: ib })}
          onOpenUser={(uid) => setDrawerUserId(uid)}
        />
      )}

      {confirmState && (
        <ConfirmModal
          title={confirmState.title}
          message={confirmState.message}
          confirmLabel={confirmState.confirmLabel}
          danger={confirmState.danger}
          onCancel={() => setConfirmState(null)}
          onConfirm={() => {
            const fn = confirmState.onConfirm;
            setConfirmState(null);
            void fn();
          }}
        />
      )}

      <div class="toasts">
        {toasts.map((t) => (
          <div key={t.id} class="toast">
            {t.msg}
          </div>
        ))}
      </div>
    </Layout>
  );
}
