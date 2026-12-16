import * as React from "react";
import { Navigate } from "react-router-dom";
import { AppShell } from "@/components/layout/AppShell";
import { Skeleton } from "@/components/ui/input";
import { useAuth } from "@/features/auth/AuthContext";

export function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { loading, authenticated } = useAuth();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <div className="w-full max-w-sm space-y-3 text-center">
          <Skeleton className="mx-auto h-10 w-10 rounded-xl" />
          <div className="text-xs text-muted-foreground">
            Verifying enterprise authentication session...
          </div>
          <Skeleton className="h-4 w-full" />
        </div>
      </div>
    );
  }

  if (!authenticated) {
    return <Navigate to="/login" replace />;
  }

  return <AppShell>{children}</AppShell>;
}
