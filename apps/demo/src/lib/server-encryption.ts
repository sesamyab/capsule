/**
 * Server-side DCA v1 rendering for the demo.
 */

import type { DcaRenderOutput } from "@sesamy/capsule-server";
import { getPublisher } from "./capsule";
import { articles } from "./articles";

/**
 * Encrypt an article. `markup` in the result is what a page embeds: the
 * `dca-data` and `dca-sealed-content` script elements. Null for an unknown article.
 *
 * The article's tier is its access group, so one period key opens every
 * article in the tier.
 */
export async function renderDcaArticle(
  resourceId: string,
  origin: string,
): Promise<DcaRenderOutput | null> {
  const article = articles[resourceId];
  if (!article) return null;

  const publisher = await getPublisher(origin);
  return publisher.render({
    resourceId,
    data: { title: article.title, author: article.author },
    items: [{ name: "bodytext", value: article.premiumContent, accessGroups: [article.tier] }],
  });
}
