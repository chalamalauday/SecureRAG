import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MarkdownRenderer } from "@/components/chat/MarkdownRenderer";

describe("MarkdownRenderer XSS & Safe Formatting (§30)", () => {
  it("neutralizes raw script tags, event handlers, and javascript URIs while rendering GFM", () => {
    const malicious = [
      "Approved leave is **15 days**.",
      "",
      "<script>window.__xss = true; alert('xss')</script>",
      '<img src="x" onerror="window.__xssImg=1" />',
      "",
      "[Click dangerous](javascript:alert(1))",
      "[Safe link](https://example.com/policy)",
      "",
      "| Policy | Days |",
      "| --- | --- |",
      "| Annual | 15 |",
    ].join("\n");

    const { container } = render(<MarkdownRenderer content={malicious} />);

    expect(screen.getByText(/Approved leave is/)).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect((window as unknown as { __xss?: boolean }).__xss).toBeUndefined();

    const links = Array.from(container.querySelectorAll("a"));
    const hrefs = links.map((a) => a.getAttribute("href"));
    expect(hrefs.some((h) => h?.startsWith("javascript:"))).toBe(false);
    expect(hrefs).toContain("https://example.com/policy");
    expect(screen.getByRole("table")).toBeInTheDocument();
  });
});
