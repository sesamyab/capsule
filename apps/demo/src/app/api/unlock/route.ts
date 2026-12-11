import { getIssuer, originOf } from "@/lib/capsule";

/**
 * POST /api/unlock
 *
 * The demo issuer's DCA v1 unlock endpoint. It verifies the signed resource,
 * decides access and returns the opened keys. See apps/demo-issuer.
 */
export async function POST(request: Request) {
  return (await getIssuer(originOf(request.headers))).unlock(request);
}
