export interface Article {
  title: string;
  teaser: string;
  /** The locked part, as HTML. */
  body: string;
  /** Articles in the same tier share period keys. */
  tier: string;
}

export const articles: Record<string, Article> = {
  "harbour-plan": {
    title: "The harbour plan goes to a vote",
    teaser: "The council meets on Thursday to decide the future of the old harbour.",
    body: "<p>The proposal has support from seven of the nine members, and building could start in spring.</p>",
    tier: "premium",
  },
  "night-trains": {
    title: "Night trains return to the coast",
    teaser: "After twelve years, the sleeper service is coming back.",
    body: "<p>Tickets go on sale in March. The first train leaves on the first of June.</p>",
    tier: "premium",
  },
};
