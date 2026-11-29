import { AuthrimError, type Session, type User } from "@authrim/core";

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function iso(value: unknown): string {
  const ms =
    typeof value === "number"
      ? value
      : typeof value === "string"
        ? Date.parse(value)
        : NaN;
  if (!Number.isFinite(ms) || !Number.isFinite(new Date(ms).getTime()))
    throw new AuthrimError("invalid_response", "Invalid session timestamp");
  return new Date(ms).toISOString();
}

/** Accept Authrim's millisecond wire dates and BFF ISO dates at the same public boundary. */
export function normalizeSessionResponse(value: unknown): {
  session: Session | null;
  user: User | null;
} {
  if (!record(value))
    throw new AuthrimError("invalid_response", "Invalid session response");
  if (value.session === null || value.session === undefined)
    return { session: null, user: null };
  const session = value.session;
  if (
    !record(session) ||
    typeof session.userId !== "string" ||
    !session.userId ||
    (session.id !== undefined && typeof session.id !== "string")
  )
    throw new AuthrimError("invalid_response", "Invalid public session");
  const user = value.user;
  if (
    user !== undefined &&
    user !== null &&
    (!record(user) || typeof user.id !== "string" || user.id !== session.userId)
  )
    throw new AuthrimError("invalid_response", "Invalid session user");
  return {
    session: {
      ...session,
      userId: session.userId,
      createdAt: iso(session.createdAt),
      expiresAt: iso(session.expiresAt),
      ...(session.lastActiveAt !== undefined && {
        lastActiveAt: iso(session.lastActiveAt),
      }),
    } as Session,
    user: user ? (user as unknown as User) : null,
  };
}
