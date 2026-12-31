/**
 * Decides how an in-app link should be followed: through the ClientRouter
 * (same-origin http/https) or as a normal document navigation (anything
 * else). Pure, so tests pin the rule without a browser or Astro.
 */

export type ClientNavigation =
  | { kind: "router"; href: string }
  | { kind: "document"; href: string };

export function resolveClientNavigation(href: string, currentHref: string): ClientNavigation {
  let url: URL;
  try {
    url = new URL(href, currentHref);
  } catch {
    return { kind: "document", href };
  }
  const current = new URL(currentHref);
  const httpish = url.protocol === "http:" || url.protocol === "https:";
  if (httpish && url.origin === current.origin) {
    return { kind: "router", href: url.href };
  }
  return { kind: "document", href: url.href };
}
