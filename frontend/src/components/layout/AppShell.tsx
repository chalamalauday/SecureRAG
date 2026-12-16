import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, NavLink, useLocation, useNavigate, useParams } from "react-router-dom";
import {
  Archive,
  BookOpen,
  ClipboardList,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  MessageSquarePlus,
  Moon,
  Pencil,
  Search,
  Shield,
  ShieldAlert,
  Sun,
  Trash2,
  UploadCloud,
  User,
  Users,
  X,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useAuth } from "@/features/auth/AuthContext";
import { useTheme } from "@/features/auth/ThemeProvider";
import { cn, formatRelativeTime } from "@/lib/utils";
import { api } from "@/services/api";
import type { ConversationSummary } from "@/types/api";

export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, authConfig, logout, hasPermission, hasRole } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const params = useParams<{ conversationId?: string }>();
  const queryClient = useQueryClient();

  const [mobileOpen, setMobileOpen] = React.useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = React.useState(false);
  const [searchTerm, setSearchTerm] = React.useState("");
  const [showArchived, setShowArchived] = React.useState(false);
  const [renameTarget, setRenameTarget] = React.useState<ConversationSummary | null>(null);
  const [renameTitle, setRenameTitle] = React.useState("");

  const canIngest =
    hasPermission("documents:ingest") ||
    hasRole("ingestor") ||
    hasRole("tenant_admin");
  const isAdmin =
    hasPermission("admin:policies:read") ||
    hasPermission("admin:users:read") ||
    hasRole("tenant_admin") ||
    hasRole("auditor");
  const canSeeResearch =
    Boolean(authConfig?.demo_enabled) ||
    hasRole("tenant_admin") ||
    hasRole("auditor");

  const convListQuery = useQuery({
    queryKey: ["conversations", user?.tenant_id, user?.user_id, searchTerm, showArchived],
    queryFn: () =>
      api.listConversations({
        search: searchTerm.trim() || undefined,
        archived: showArchived,
        limit: 50,
      }),
    enabled: Boolean(user),
  });

  const createConvMutation = useMutation({
    mutationFn: () => api.createConversation("New conversation"),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: ["conversations"] });
      navigate(`/chat/${created.id}`);
      setMobileOpen(false);
    },
  });

  const updateConvMutation = useMutation({
    mutationFn: ({
      id,
      payload,
    }: {
      id: string;
      payload: { title?: string; archived?: boolean };
    }) => api.updateConversation(id, payload),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["conversations"] });
      setRenameTarget(null);
    },
  });

  const deleteConvMutation = useMutation({
    mutationFn: (id: string) => api.deleteConversation(id),
    onSuccess: (_res, deletedId) => {
      void queryClient.invalidateQueries({ queryKey: ["conversations"] });
      if (params.conversationId === deletedId) {
        navigate("/chat");
      }
    },
  });

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  const navItems = [
    { to: "/knowledge", label: "Knowledge Base", icon: BookOpen, show: true },
    { to: "/ingestion", label: "Ingestion", icon: UploadCloud, show: canIngest },
    { to: "/admin", label: "Admin Overview", icon: LayoutDashboard, show: isAdmin },
    { to: "/admin/users", label: "Users & Roles", icon: Users, show: isAdmin },
    { to: "/admin/policies", label: "Policies & ACLs", icon: KeyRound, show: isAdmin },
    { to: "/admin/audit", label: "Audit Logs", icon: ClipboardList, show: isAdmin },
    { to: "/research", label: "Research Metrics", icon: FlaskConical, show: canSeeResearch },
  ].filter((item) => item.show);

  const sidebarBody = (
    <div className="flex h-full flex-col bg-card text-card-foreground">
      {/* Brand header */}
      <div className="flex items-center justify-between border-b px-4 py-3.5">
        <Link to="/chat" className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
            <Shield className="h-4 w-4 text-accent" />
          </div>
          <div className="leading-tight">
            <div className="text-sm font-semibold tracking-tight">SecureRAG</div>
            <div className="text-[11px] text-muted-foreground">
              {user?.tenant_id ?? "enterprise"}
            </div>
          </div>
        </Link>
        <Button
          variant="ghost"
          size="icon"
          className="lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </Button>
      </div>

      {/* Primary New Chat + Search */}
      <div className="space-y-2 border-b p-3">
        <Button
          variant="default"
          className="w-full justify-start gap-2"
          onClick={() => createConvMutation.mutate()}
          disabled={createConvMutation.isPending}
        >
          <MessageSquarePlus className="h-4 w-4 text-accent" />
          New chat
        </Button>

        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
          <Input
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search conversations..."
            aria-label="Search conversations"
            className="h-8 pl-8 text-xs"
          />
        </div>

        <div className="flex items-center justify-between text-[11px] text-muted-foreground">
          <span>{showArchived ? "Archived chats" : "Recent chats"}</span>
          <button
            type="button"
            onClick={() => setShowArchived((s) => !s)}
            className="font-medium text-accent hover:underline"
          >
            {showArchived ? "Show active" : "Show archived"}
          </button>
        </div>
      </div>

      {/* Conversation History */}
      <div className="flex-1 overflow-y-auto px-2 py-2">
        <div className="space-y-1">
          {(convListQuery.data?.items ?? []).length === 0 ? (
            <div className="px-2 py-4 text-center text-xs text-muted-foreground">
              {showArchived
                ? "No archived conversations."
                : "Start a conversation to ask permission-scoped questions."}
            </div>
          ) : (
            (convListQuery.data?.items ?? []).map((conv) => {
              const active =
                location.pathname === `/chat/${conv.id}` ||
                params.conversationId === conv.id;
              return (
                <div
                  key={conv.id}
                  className={cn(
                    "group flex items-center justify-between rounded-md px-2.5 py-2 text-xs transition-colors",
                    active
                      ? "bg-secondary font-medium text-foreground"
                      : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                  )}
                >
                  <button
                    type="button"
                    onClick={() => {
                      navigate(`/chat/${conv.id}`);
                      setMobileOpen(false);
                    }}
                    className="min-w-0 flex-1 text-left"
                  >
                    <div className="flex items-center gap-1.5 truncate">
                      <span className="truncate">{conv.title}</span>
                      {conv.invalidated_message_count > 0 && (
                        <ShieldAlert
                          aria-label="Contains revoked historical messages"
                          className="h-3.5 w-3.5 shrink-0 text-amber-500"
                        />
                      )}
                    </div>
                    <div className="text-[10px] text-muted-foreground/80">
                      {formatRelativeTime(conv.last_message_at)}
                    </div>
                  </button>

                  <div className="ml-1 flex shrink-0 items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100 focus-within:opacity-100">
                    <button
                      type="button"
                      aria-label={`Rename ${conv.title}`}
                      onClick={() => {
                        setRenameTarget(conv);
                        setRenameTitle(conv.title);
                      }}
                      className="rounded p-1 hover:bg-background"
                    >
                      <Pencil className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      aria-label={conv.archived ? `Unarchive ${conv.title}` : `Archive ${conv.title}`}
                      onClick={() =>
                        updateConvMutation.mutate({
                          id: conv.id,
                          payload: { archived: !conv.archived },
                        })
                      }
                      className="rounded p-1 hover:bg-background"
                    >
                      <Archive className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete ${conv.title}`}
                      onClick={() => deleteConvMutation.mutate(conv.id)}
                      className="rounded p-1 text-destructive hover:bg-background"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Role-based workspace navigation */}
        <div className="mt-4 border-t pt-3">
          <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
            Workspaces
          </div>
          <nav className="space-y-0.5" aria-label="Workspace navigation">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === "/admin"}
                  onClick={() => setMobileOpen(false)}
                  className={({ isActive }) =>
                    cn(
                      "flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-xs transition-colors",
                      isActive
                        ? "bg-primary text-primary-foreground font-medium"
                        : "text-muted-foreground hover:bg-secondary hover:text-foreground"
                    )
                  }
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </nav>
        </div>
      </div>

      {/* User profile footer */}
      <div className="border-t p-3">
        <div className="flex items-center justify-between gap-2">
          <Link
            to="/profile"
            onClick={() => setMobileOpen(false)}
            className="flex min-w-0 flex-1 items-center gap-2 rounded-md p-1.5 hover:bg-secondary"
          >
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary/15 text-xs font-semibold text-primary dark:text-accent">
              <User className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs font-medium">{user?.user_id}</div>
              <div className="flex items-center gap-1 text-[10px] text-muted-foreground">
                <span className="truncate">{user?.department_id}</span>
                <span>·</span>
                <span>L{user?.clearance}</span>
              </div>
            </div>
          </Link>

          <div className="flex shrink-0 items-center gap-1">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => void handleLogout()}
              aria-label="Sign out"
            >
              <LogOut className="h-4 w-4" />
            </Button>
          </div>
        </div>

        <div className="mt-1.5 flex flex-wrap gap-1 px-1.5">
          {(user?.roles ?? []).map((r) => (
            <Badge key={r} variant="secondary" className="text-[10px] px-1.5 py-0">
              {r}
            </Badge>
          ))}
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen w-full overflow-hidden bg-background text-foreground">
      {/* Desktop collapsible sidebar */}
      {!sidebarCollapsed && (
        <aside className="hidden w-72 shrink-0 border-r lg:block">{sidebarBody}</aside>
      )}

      {/* Mobile slide-over */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 h-full w-72 border-r">{sidebarBody}</aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-12 shrink-0 items-center justify-between border-b bg-card px-4">
          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="hidden h-8 w-8 lg:inline-flex"
              onClick={() => setSidebarCollapsed((c) => !c)}
              aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              <Menu className="h-4 w-4" />
            </Button>
            <span className="text-xs font-medium text-muted-foreground">
              Authorized Session ·{" "}
              <span className="text-foreground font-semibold">{user?.user_id}</span>
            </span>
          </div>

          <div className="flex items-center gap-2">
            {authConfig?.demo_enabled && (
              <Link to="/login?switch=1">
                <Badge variant="accent" className="cursor-pointer">
                  Switch Demo Profile
                </Badge>
              </Link>
            )}
            <Badge variant="outline" className="hidden sm:inline-flex">
              RLS Enforced
            </Badge>
          </div>
        </header>

        <main className="min-h-0 flex-1 overflow-y-auto">{children}</main>
      </div>

      {/* Rename conversation dialog */}
      <Dialog
        open={Boolean(renameTarget)}
        onOpenChange={(open) => {
          if (!open) setRenameTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Rename Conversation</DialogTitle>
            <DialogDescription>
              Update the display title for your personal conversation history.
            </DialogDescription>
          </DialogHeader>
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              if (!renameTarget || !renameTitle.trim()) return;
              updateConvMutation.mutate({
                id: renameTarget.id,
                payload: { title: renameTitle.trim() },
              });
            }}
          >
            <Input
              value={renameTitle}
              onChange={(e) => setRenameTitle(e.target.value)}
              maxLength={200}
              required
            />
            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="outline"
                onClick={() => setRenameTarget(null)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={updateConvMutation.isPending}>
                Save title
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
