/**
 * Server-side DCA v1 rendering for the demo.
 */

import { getPublisher } from "./capsule";
import { articles } from "./articles";

/**
 * Encrypt an article and return the markup to embed: the `dca-data` and
 * `dca-sealed-content` script elements. Null for an unknown article.
 *
 * The article's tier is its access group, so one period key opens every
 * article in the tier.
 */
export async function renderDcaArticle(resourceId: string, origin: string): Promise<string | null> {
  const article = articles[resourceId];
  if (!article) return null;

  const publisher = await getPublisher(origin);
  const { markup } = await publisher.render({
    resourceId,
    data: { title: article.title, author: article.author },
    items: [{ name: "bodytext", value: article.premiumContent, accessGroups: [article.tier] }],
  });
  return markup;
}
