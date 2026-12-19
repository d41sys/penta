"use client";

import { useState } from "react";

export function SiteHeader() {
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <header className="site-header">
      <div className="container nav-inner">
        <a href="#top" className="wordmark" aria-label="Penta home">
          <svg
            className="wordmark__mark"
            viewBox="0 0 20 20"
            fill="none"
            aria-hidden="true"
          >
            <rect
              x="2"
              y="2"
              width="16"
              height="16"
              rx="4"
              stroke="currentColor"
              strokeWidth="1.6"
            />
            <path
              d="M6.5 7.5H13.5M6.5 12.5H11"
              stroke="var(--color-accent)"
              strokeWidth="1.8"
              strokeLinecap="round"
            />
          </svg>
          Penta
        </a>

        <nav
          aria-label="Primary"
          className={`nav-links ${menuOpen ? "is-open" : ""}`}
        >
          <a href="#why-penta" onClick={() => setMenuOpen(false)}>
            Why Penta
          </a>
          <a href="#platform" onClick={() => setMenuOpen(false)}>
            Platform
          </a>
          <a href="#compare" onClick={() => setMenuOpen(false)}>
            Compare
          </a>
          <a href="#toolkit" onClick={() => setMenuOpen(false)}>
            Toolkit
          </a>
          <a href="#themes" onClick={() => setMenuOpen(false)}>
            Themes
          </a>
        </nav>

        <div className="nav-actions">
          <button
            type="button"
            className="btn btn--quiet btn--sm nav-menu-toggle"
            aria-expanded={menuOpen}
            aria-label="Toggle navigation menu"
            onClick={() => setMenuOpen((v) => !v)}
          >
            {menuOpen ? "Close" : "Menu"}
          </button>
          <a href="#whitelist" className="btn btn--quiet btn--sm">
            Wave 1 access
          </a>
        </div>
      </div>
    </header>
  );
}
