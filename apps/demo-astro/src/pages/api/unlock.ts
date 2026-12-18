import type { APIRoute } from "astro";
import { getIssuer } from "../../lib/encryption";

/** The demo issuer's DCA v1 unlock endpoint. See apps/demo-issuer. */
export const POST: APIRoute = async ({ request }) => (await getIssuer()).unlock(request);
