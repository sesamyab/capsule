import { headers } from "next/headers";
import { notFound } from "next/navigation";
import { getArticle, getAllArticleIds } from "@/lib/articles";
import { originOf } from "@/lib/capsule";
import { renderDcaArticle } from "@/lib/server-encryption";
import { EncryptedSection } from "@/components/EncryptedSection";
import { AboveLockAds, ArticleAdSetup } from "@/components/ArticleAds";
import { DemoLayout } from "@/components/DemoLayout";

/** Opt out of static generation — secrets are not available at build time */
export const dynamic = "force-dynamic";

interface ArticlePageProps {
  params: Promise<{ slug: string }>;
}

export default async function ArticlePage({ params }: ArticlePageProps) {
  const { slug } = await params;
  const article = getArticle(slug);

  if (!article) {
    notFound();
  }

  // Render DCA-encrypted content server-side
  const dcaMarkup = (await renderDcaArticle(slug, originOf(headers())))?.markup;

  return (
    <DemoLayout>
      {/* 
        ============================================================
        DCA ENCRYPTED ARTICLE
        ============================================================
        This page demonstrates the DCA (Delegated Content Access) standard.
        The encrypted content below is embedded at request time.
        Decryption happens client-side using Web Crypto API.
        ============================================================
      */}

      {/* The dca-data and dca-sealed-content script elements */}
      {dcaMarkup && (
        <div
          dangerouslySetInnerHTML={{
            __html: dcaMarkup,
          }}
        />
      )}

      <ArticleAdSetup article={article} />

      <main className="article-page">
        {/* publisher-content-id is the Capsule contentId; spread to satisfy JSX typing */}
        <article {...({ "publisher-content-id": article.id } as Record<string, string>)}>
          <header className="article-header">
            <h1>{article.title}</h1>
            <div className="article-meta">
              <span>By {article.author}</span>
              <span>•</span>
              <time dateTime={article.publishedAt}>
                {new Date(article.publishedAt).toLocaleDateString("en-US", {
                  year: "numeric",
                  month: "long",
                  day: "numeric",
                })}
              </time>
            </div>
          </header>

          <section className="preview-content">
            {article.previewContent.split("\n\n").map((paragraph, i) => (
              <p key={i}>{paragraph}</p>
            ))}
          </section>

          <AboveLockAds article={article} />

          <section className="premium-section">
            {/* DCA client-side decryption component */}
            <EncryptedSection
              resourceId={article.id}
              contentName="bodytext"
              hasEncryptedContent={!!dcaMarkup}
              tier={article.tier}
            />
          </section>
        </article>
      </main>
    </DemoLayout>
  );
}

// Generate static paths for all articles
export async function generateStaticParams() {
  const ids = getAllArticleIds();
  return ids.map((id) => ({ slug: id }));
}
