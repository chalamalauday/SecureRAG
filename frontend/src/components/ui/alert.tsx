import * as React from "react";
import { cn } from "@/lib/utils";

export function Alert({
  className,
  variant = "default",
  ...props
}: React.HTMLAttributes<HTMLDivElement> & {
  variant?: "default" | "destructive" | "warning" | "success";
}) {
  const styles = {
    default: "border-border bg-card text-card-foreground",
    destructive:
      "border-destructive/40 bg-destructive/10 text-destructive dark:text-red-300",
    warning:
      "border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200",
    success:
      "border-emerald-500/40 bg-emerald-500/10 text-emerald-900 dark:text-emerald-200",
  }[variant];

  return (
    <div
      role="alert"
      className={cn(
        "relative w-full rounded-lg border p-3.5 text-sm leading-relaxed",
        styles,
        className
      )}
      {...props}
    />
  );
}

export const Select = React.forwardRef<
  HTMLSelectElement,
  React.SelectHTMLAttributes<HTMLSelectElement>
>(({ className, ...props }, ref) => (
  <select
    ref={ref}
    className={cn(
      "flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50",
      className
    )}
    {...props}
  />
));
Select.displayName = "Select";
