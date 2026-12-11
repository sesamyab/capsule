"use client";

/**
 * EncryptedSection - Demo component showing DCA v1 client-side decryption.
 *
 * Uses the @sesamy/capsule DcaClient for all cryptographic operations.
 * This version provides verbose logging for demonstration purposes.
 */

import { useState, useEffect, useRef } from "react";
import { useConsole } from "./ConsoleContext";
import { KeyManager } from "./KeyManager";

interface EncryptedSectionProps {
  resourceId: string;
  /** The DCA content name (e.g. "bodytext") */
  contentName: string;
  /** The article's access group (e.g. "TierA") */
  tier: string;
  /** Whether the page has DCA-encrypted content embedded */
  hasEncryptedContent: boolean;
  /** Issuer name to unlock with */
  issuerName?: string;
}

type UnlockState = "locked" | "unlocking" | "unlocked" | "error";
type AccessType = "article" | "tier";

const UNLOCK_PATH = "/api/unlock";

/** Thrown instead of asking the issuer when the reader has not clicked unlock. */
class NotRequested extends Error {}

export function EncryptedSection({
  resourceId,
  contentName,
  tier,
  hasEncryptedContent,
  issuerName = "sesamy-demo",
}: EncryptedSectionProps) {
  const [state, setState] = useState<UnlockState>("locked");
  const [decryptedContent, setDecryptedContent] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isInitializing, setIsInitializing] = useState(true);
  const [shareUrl, setShareUrl] = useState<string | null>(null);
  const [isSharing, setIsSharing] = useState(false);
  const contentRef = useRef<HTMLDivElement>(null);
  const clientRef = useRef<InstanceType<typeof import("@sesamy/capsule").DcaClient> | null>(null);
  /** What the reader asked to unlock; null until they click. */
  const accessRef = useRef<AccessType | null>(null);
  const initRanRef = useRef(false);
  const placedRef = useRef(false);
  const { log } = useConsole();

  // Place decrypted content via the managed renderToPage path — this sets the
  // innerHTML on the in-position [data-dca-content-name] container and emits the
  // dca:rendered lifecycle event (which the ad adapter binds to). Then run any
  // embedded scripts.
  useEffect(() => {
    if (state !== "unlocked" || !contentRef.current || placedRef.current || !decryptedContent) return;
    placedRef.current = true;

    const contentElement = contentRef.current;
    const html = formatMarkdown(decryptedContent);
    const root = contentElement.closest("article") ?? document;

    if (clientRef.current) {
      clientRef.current.renderToPage({ [contentName]: html }, root);
      log("Placed content via renderToPage — 'dca:rendered' emitted", "info");
    } else {
      contentElement.innerHTML = html;
    }

    // innerHTML does not execute <script> tags; re-inject so embedded demos run.
    const scripts = contentElement.querySelectorAll("script");
    scripts.forEach((oldScript) => {
      const newScript = document.createElement("script");
      Array.from(oldScript.attributes).forEach((attr) => {
        newScript.setAttribute(attr.name, attr.value);
      });
      newScript.textContent = oldScript.textContent;
      oldScript.parentNode?.replaceChild(newScript, oldScript);
    });
    if (scripts.length > 0) {
      log(`Executed ${scripts.length} embedded script(s)`, "info");
    }

    // Back-compat custom event (superseded by dca:rendered).
    contentElement.dispatchEvent(
      new CustomEvent("dca:unlocked", {
        bubbles: true,
        detail: { resourceId, element: contentElement },
      }),
    );
  }, [state, decryptedContent, log, resourceId, contentName]);

  // Allow re-placement (and a fresh dca:rendered emission) if content re-locks.
  useEffect(() => {
    if (state !== "unlocked") placedRef.current = false;
  }, [state]);

  // Initialize the DCA client (guarded against React Strict Mode double-mount)
  useEffect(() => {
    if (initRanRef.current) return;
    initRanRef.current = true;

    async function init() {
      try {
        log(`Loading article "${resourceId}"...`, "info");
        log("Initializing DCA client (@sesamy/capsule)...", "key");

        const { DcaClient } = await import("@sesamy/capsule");
        const client = new DcaClient({
          // The client only takes https unlock URLs. The two functions below
          // send to the same path on this host, so http://localhost works too.
          unlockUrls: { [issuerName]: `https://${window.location.host}${UNLOCK_PATH}` },
          unlockFn: async (_url, body) => {
            if (!accessRef.current) throw new NotRequested("Not unlocked yet");
            log(`POST ${UNLOCK_PATH}?access=${accessRef.current}`, "network");
            const response = await fetch(`${UNLOCK_PATH}?access=${accessRef.current}`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(body),
            });
            const answer = await response.json();
            if (!response.ok) {
              throw new Error(`Issuer refused: ${answer.error ?? response.status}. Reload the page and try again.`);
            }
            return answer;
          },
          shareFetch: (_url, init) => {
            log(`POST ${UNLOCK_PATH} (Authorization: Bearer <share grant>)`, "network");
            return fetch(UNLOCK_PATH, init);
          },
        });
        clientRef.current = client;

        if (!DcaClient.hasDcaContent()) {
          log("No DCA content found on page", "info");
          return;
        }
        log("DCA v1 page found (script.dca-data)", "info");

        const shared = DcaClient.getShareTokenFromUrl() !== null;
        if (shared) log("Share grant detected in URL", "key");

        // Opens with a stored period key or the share grant, if there is one.
        // Neither needs a click.
        try {
          const content = await client.processPage({ issuerName });
          setDecryptedContent(content[contentName]);
          setState("unlocked");
          log(
            shared
              ? "✨ Article opened without a click (share grant or stored period key)"
              : `✨ Article opened with a stored ${tier} period key, no issuer call`,
            "success",
          );
          if (shared) {
            const url = new URL(window.location.href);
            url.searchParams.delete("share");
            window.history.replaceState({}, "", url.toString());
          }
        } catch (err) {
          if (!(err instanceof NotRequested)) throw err;
          log(
            shared
              ? "The share grant did not open this article. Grants need https, so they do not work on http://localhost"
              : `No stored ${tier} period key. Click 'Unlock' to request keys from the issuer`,
            "info",
          );
        }
      } catch (err) {
        console.error("Failed to open DCA content:", err);
        const message = err instanceof Error ? err.message : "Failed to initialize";
        log(`Error: ${message}`, "error");
        setError(message);
        setState("error");
      } finally {
        setIsInitializing(false);
      }
    }

    init();
  }, [resourceId, contentName, tier, issuerName, log]);

  const handleUnlock = async (access: AccessType) => {
    const client = clientRef.current;
    if (!client) {
      setError("Not ready");
      return;
    }

    setError(null);
    setState("unlocking");
    accessRef.current = access;
    log(
      access === "article"
        ? "Requesting this article's content key (one-time)"
        : `Requesting the ${tier} period keys (reused across ${tier} articles)`,
      "info",
    );

    try {
      const content = await client.processPage({ issuerName, shareToken: null });
      setDecryptedContent(content[contentName]);
      setState("unlocked");
      log(`Content decrypted (${content[contentName].length} chars)`, "success");
      log(`✨ Article unlocked via ${access}!`, "success");
    } catch (err) {
      console.error("DCA unlock failed:", err);
      const message = err instanceof Error ? err.message : "Unlock failed";
      log(`Unlock failed: ${message}`, "error");
      setError(message);
      setState("error");
    }
  };

  // Handle share link generation
  const handleShare = async () => {
    setIsSharing(true);
    try {
      log("Generating share grant...", "network");
      const response = await fetch("/api/share", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          resourceId,
          contentNames: [contentName],
          expiresIn: 7 * 24 * 3600, // 7 days
        }),
      });

      if (!response.ok) {
        throw new Error(`Failed to create share link: ${response.status}`);
      }

      const data = await response.json();
      setShareUrl(data.shareUrl);
      log(`Share link created (expires in 7 days)`, "success");
      log(`Share URL: ${data.shareUrl}`, "info");

      // Copy to clipboard
      try {
        await navigator.clipboard.writeText(data.shareUrl);
        log("Share link copied to clipboard!", "success");
      } catch {
        log("Share link generated (copy manually from the URL below)", "info");
      }
    } catch (err) {
      log(`Share link error: ${err instanceof Error ? err.message : "Unknown error"}`, "error");
    } finally {
      setIsSharing(false);
    }
  };

  // Render states
  if (!hasEncryptedContent) {
    return (
      <div className="locked-section">
        <div className="locked-overlay error">
          <div className="lock-icon">⚠️</div>
          <p>No encrypted content available</p>
        </div>
      </div>
    );
  }

  if (isInitializing) {
    return (
      <div className="locked-section">
        <div className="locked-overlay">
          <div className="lock-icon">🔐</div>
          <p>Initializing DCA client...</p>
          <div className="loading-spinner" />
        </div>
      </div>
    );
  }

  if (state === "unlocked" && decryptedContent) {
    return (
      <div className="unlocked-section">
        <div className="unlock-banner">
          <span>🔓</span>
          <span>Content decrypted locally via DCA (issuer: {issuerName})</span>
        </div>
        <div className="unlock-key-manager" style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
          <KeyManager />
          <button
            onClick={handleShare}
            disabled={isSharing}
            style={{
              padding: "0.4rem 0.8rem",
              fontSize: "0.85rem",
              cursor: isSharing ? "wait" : "pointer",
              opacity: isSharing ? 0.6 : 1,
            }}
          >
            {isSharing ? "Creating..." : "🔗 Share Link"}
          </button>
        </div>
        {shareUrl && (
          <div style={{
            margin: "0.5rem 0",
            padding: "0.5rem",
            background: "var(--color-surface, #f0f0f0)",
            borderRadius: "4px",
            fontSize: "0.8rem",
            wordBreak: "break-all",
          }}>
            <strong>Share URL:</strong>{" "}
            <a href={shareUrl} style={{ color: "var(--color-link, #0070f3)" }}>
              {shareUrl}
            </a>
          </div>
        )}
        <div
          ref={contentRef}
          className="premium-content"
          data-dca-content-name={contentName}
          suppressHydrationWarning
        />
      </div>
    );
  }

  return (
    <div className="locked-section">
      <div className="locked-overlay">
        {state === "error" ? (
          <>
            <div className="lock-icon">⚠️</div>
            <p className="error-message">{error}</p>
            <div className="unlock-buttons">
              <button onClick={() => handleUnlock("article")}>Try Again</button>
            </div>
          </>
        ) : state === "unlocking" ? (
          <>
            <div className="lock-icon">🔑</div>
            <p>Requesting keys from issuer...</p>
            <div className="loading-spinner" />
          </>
        ) : (
          <>
            <div className="lock-icon">🔒</div>
            <h3>Premium Content</h3>
            <p>This content is encrypted with DCA (Delegated Content Access).</p>
            <div className="unlock-buttons">
              <button onClick={() => handleUnlock("article")} className="primary">
                <span className="button-icon">📄</span>
                <span className="button-text">
                  <strong>Unlock Article</strong>
                  <small>Single article — content key (one-time)</small>
                </span>
              </button>
              <button onClick={() => handleUnlock("tier")} className="secondary">
                <span className="button-icon">🔑</span>
                <span className="button-text">
                  <strong>Unlock {tier}</strong>
                  <small>Period key — cached, opens every {tier} article</small>
                </span>
              </button>
            </div>
            <p className="hint">
              <strong>Article:</strong> returns this article&apos;s content key, which is not stored.<br />
              <strong>{tier}:</strong> returns the tier&apos;s period keys, stored until they expire.
            </p>
          </>
        )}
      </div>
    </div>
  );
}

// Simple markdown-to-HTML converter
function formatMarkdown(content: string): string {
  return content
    .replace(/^### (.*$)/gim, "<h3>$1</h3>")
    .replace(/^## (.*$)/gim, "<h2>$1</h2>")
    .replace(/^# (.*$)/gim, "<h1>$1</h1>")
    .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
    .replace(/\*(.*?)\*/g, "<em>$1</em>")
    .replace(/`(.*?)`/g, "<code>$1</code>")
    .replace(/^- (.*$)/gim, "<li>$1</li>")
    .replace(/^\d+\. (.*$)/gim, "<li>$1</li>")
    .replace(/^---$/gim, "<hr />")
    .replace(/\n\n/g, "</p><p>");
}
