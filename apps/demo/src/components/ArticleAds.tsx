import type { Article } from "@/lib/articles";
import { AdDemoScripts } from "./AdDemoScripts";

/**
 * The cleartext ad manifest and the ad adapter. The manifest is outside the
 * encrypted payload and the same for every reader. See the Ads API guide.
 *
 * Change `adsKey` when ad markers appear or disappear without a page load: the
 * adapter then starts again and reads them.
 */
export function ArticleAdSetup({ article, adsKey }: { article: Article; adsKey?: string }) {
  if (!article.ads) return null;
  const manifest = {
    version: "1.0",
    page: { contentId: article.id },
    slots: article.ads.slots.map((s) => ({
      id: s.id,
      contentId: article.id,
      sizes: s.sizes,
      minHeight: s.minHeight,
      lazy: s.lazy ?? false,
      adUnitPath: s.adUnitPath,
    })),
  };
  return (
    <>
      <script
        type="application/json"
        className="dca-ad-manifest"
        dangerouslySetInnerHTML={{
          __html: JSON.stringify(manifest).replace(/</g, "\\u003c"),
        }}
      />
      <AdDemoScripts key={adsKey} />
    </>
  );
}

/** Page ads OUTSIDE the lock: normal page ads, filled immediately. */
export function AboveLockAds({ article }: { article: Article }) {
  return article.ads?.slots
    .filter((s) => s.placement === "above-lock")
    .map((s) => (
      <div
        key={s.id}
        className="dca-ad-slot"
        data-dca-ad={s.id}
        data-dca-ad-size={s.sizes.map(([w, h]) => `${w}x${h}`).join(",")}
        style={{ minHeight: s.minHeight }}
      />
    ));
}
