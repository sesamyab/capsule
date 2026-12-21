import Link from "next/link";

export default function Home() {
  return (
    <main className="home-page">
      <section className="hero">
        <h1>Capsule</h1>
        <p className="tagline">
          An open standard for secure, client-side article encryption
        </p>
      </section>

      <section className="features">
        <div className="feature-grid">
          <div className="feature-card">
            <div className="feature-icon">⚡</div>
            <h3>Easy & Fast</h3>
            <p>
              Encrypt articles as you render them, and unlock them in the browser
              or on your server.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">🔒</div>
            <h3>Secure by Design</h3>
            <p>
              Envelope encryption with the Web Crypto API. Every page is signed,
              and no secret is shared with the issuer.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">🌐</div>
            <h3>Open Standard</h3>
            <p>
              Follows Delegated Content Access v1. Publishers for JavaScript and
              PHP write the same pages.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">🔌</div>
            <h3>No Dependencies</h3>
            <p>
              Works independently of CMS, authentication, or permission systems.
              Pure encryption, nothing else.
            </p>
          </div>
        </div>
      </section>

      <section className="how-it-works">
        <h2>How It Works</h2>
        <p style={{ textAlign: "center", maxWidth: "700px", margin: "0 auto 2rem", opacity: 0.8 }}>
          Capsule implements <strong>Delegated Content Access (DCA)</strong> — a
          delegation protocol that separates content encryption (publisher) from
          access control (issuer). Publishers seal keys with ECDH P-256; issuers
          unseal them only when access is granted.
        </p>
        <div className="flow-steps">
          <div className="flow-step">
            <div className="step-number">1</div>
            <div className="step-content">
              <h4>Publisher Encrypts</h4>
              <p>Each locked part gets its own key. The keys are sealed to each issuer, and the page is signed.</p>
            </div>
          </div>
          <div className="flow-arrow">→</div>
          <div className="flow-step">
            <div className="step-number">2</div>
            <div className="step-content">
              <h4>Embed in HTML</h4>
              <p>The encrypted article travels in the page as JSON script elements. Works with caching and CDNs.</p>
            </div>
          </div>
          <div className="flow-arrow">→</div>
          <div className="flow-step">
            <div className="step-number">3</div>
            <div className="step-content">
              <h4>Issuer Unlocks</h4>
              <p>The client sends the sealed keys to the issuer, which returns them if the reader has access.</p>
            </div>
          </div>
          <div className="flow-arrow">→</div>
          <div className="flow-step">
            <div className="step-number">4</div>
            <div className="step-content">
              <h4>Decrypt</h4>
              <p>The browser or your server decrypts the article. The issuer never sees it.</p>
            </div>
          </div>
        </div>
      </section>

      <section className="dca-highlight" style={{ padding: "2rem 1rem", textAlign: "center" }}>
        <h2>Unlock in the Browser or on the Server</h2>
        <p style={{ maxWidth: "700px", margin: "0 auto 1rem" }}>
          In the browser, one cached page serves every reader. On the server,
          subscribers get the readable article straight away. The same encrypted
          article works for both, on Vercel, Cloudflare Workers or AWS Lambda.
        </p>
        <p style={{ maxWidth: "700px", margin: "0 auto", opacity: 0.7, fontSize: "0.9rem" }}>
          Read more in <Link href="/server-unlock">Unlock on the server</Link>.
        </p>
      </section>

      <section className="cta-section">
        <h2>Get Started</h2>
        <div className="cta-buttons">
          <Link href="/demo" className="cta-button primary">
            Try the Demo
          </Link>
          <Link href="/spec" className="cta-button secondary">
            Read the Spec
          </Link>
          <Link href="/client" className="cta-button secondary">
            Client Documentation
          </Link>
        </div>
      </section>
    </main>
  );
}
