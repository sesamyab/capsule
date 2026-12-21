import { readFileSync } from "fs";
import { join } from "path";
import { MarkdownPage } from "@/components/MarkdownPage";

export default function ServerUnlockPage() {
  const content = readFileSync(
    join(process.cwd(), "docs/08-server-unlock.md"),
    "utf-8",
  );
  return <MarkdownPage content={content} />;
}
