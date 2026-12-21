import { cookies, headers } from "next/headers";
import Link from "next/link";
import { notFound } from "next/navigation";
import { AboveLockAds, ArticleAdSetup } from "@/components/ArticleAds";
import { DemoLayout } from "@/components/DemoLayout";
import { EncryptedSection } from "@/components/EncryptedSection";
import { getArticle } from "@/lib/articles";
import { originOf } from "@/lib/capsule";
import { formatMarkdown } from "@/lib/format-markdown";
import { renderDcaArticle } from "@/lib/server-encryption";
import { SUBSCRIBER_COOKIE, unlockOnServer } from "@/lib/server-unlock";

/** Rendered per reader. Next.js also sends `no-store`, which an unlocked page needs. */
export const dynamic = "force-dynamic";

async function signIn() {
  "use server";
  cookies().set(SUBSCRIBER_COOKIE, "1", { httpOnly: true, sameSite: "lax", path: "/" });
}

async function signOut() {
  "use server";
  cookies().delete(SUBSCRIBER_COOKIE);
}

interface ServerArticlePageProps {
  params: Promise<{ slug: string }>;
}

export default async function ServerArticlePage({ params }: ServerArticlePageProps) {
  const { slug } = await params;
  const article = getArticle(slug);
  const origin = originOf(headers());
  const delivery = await renderDcaArticle(slug, origin);
  if (!article || !delivery) notFound();

  const isSubscriber = cookies().get(SUBSCRIBER_COOKIE)?.value === "1";
  const content = await unlockOnServer(delivery, { origin, isSubscriber });

  return (
    <DemoLayout>
      {/* Locked: send the encrypted article, so the browser can unlock it */}
      {!content && <div dangerouslySetInnerHTML={{ __html: delivery.markup }} />}

      {/* Signing in or out swaps the article, and its ad markers, without a page load */}
      <ArticleAdSetup article={article} adsKey={content ? "unlocked" : "locked"} />

      <main className="article-page">
        <article {...({ "publisher-content-id": article.id } as Record<string, string>)}>
          <header className="article-header">
            <h1>{article.title}</h1>
            <div className="article-meta">
              <span>By {article.author}</span>
              <span>•</span>
              <Link href={`/article/${article.id}`}>Unlock in the browser instead</Link>
            </div>
          </header>

          <form action={isSubscriber ? signOut : signIn} style={{ marginBottom: "1.5rem" }}>
            <button type="submit" style={{ padding: "0.5rem 1rem", cursor: "pointer" }}>
              {isSubscriber ? "Sign out" : "Sign in as a subscriber"}
            </button>
          </form>

          <section className="preview-content">
            {article.previewContent.split("\n\n").map((paragraph, i) => (
              <p key={i}>{paragraph}</p>
            ))}
          </section>

          <AboveLockAds article={article} />

          <section className="premium-section">
            {content ? (
              <div className="unlocked-section">
                <div className="unlock-banner">
                  <span>🔓</span>
                  <span>Unlocked on the server</span>
                </div>
                <div
                  className="premium-content"
                  dangerouslySetInnerHTML={{ __html: formatMarkdown(content.bodytext) }}
                />
              </div>
            ) : (
              <EncryptedSection
                resourceId={article.id}
                contentName="bodytext"
                hasEncryptedContent
                tier={article.tier}
              />
            )}
          </section>
        </article>
      </main>
    </DemoLayout>
  );
}
