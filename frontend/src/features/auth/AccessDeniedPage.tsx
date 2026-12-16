import { Link } from "react-router-dom";
import { ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export function AccessDeniedPage({ reason }: { reason?: string }) {
  return (
    <div className="flex min-h-[70vh] items-center justify-center p-6">
      <Card className="w-full max-w-md">
        <CardHeader>
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-destructive/15 text-destructive">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <CardTitle className="pt-2">Access Denied</CardTitle>
          <CardDescription>
            {reason ||
              "Your authenticated identity does not hold the required permissions for this workspace."}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex gap-2">
          <Button asChild>
            <Link to="/chat">Return to Assistant</Link>
          </Button>
          <Button variant="outline" asChild>
            <Link to="/profile">View My Permissions</Link>
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
