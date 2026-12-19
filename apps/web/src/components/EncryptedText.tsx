"use client";

import { useEffect, useRef, useState } from "react";

const GLYPHS = "0123456789abcdef/:._-";

interface EncryptedTextProps {
  text: string;
  className?: string;
}

/**
 * Aceternity-inspired Encrypted Text decoder tuned for Cobalt machine values.
 * Renders the real text immediately on SSR and only scrambles briefly when
 * `text` changes on interaction, respecting prefers-reduced-motion.
 */
export function EncryptedText({ text, className }: EncryptedTextProps) {
  const [display, setDisplay] = useState(text);
  const mountedRef = useRef(false);

  useEffect(() => {
    if (!mountedRef.current) {
      mountedRef.current = true;
      return;
    }

    if (
      typeof window === "undefined" ||
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
      setDisplay(text);
      return;
    }

    let frame = 0;
    const totalFrames = Math.max(8, Math.min(18, text.length));
    const timer = window.setInterval(() => {
      frame += 1;
      const lockedCount = Math.floor((frame / totalFrames) * text.length);
      let out = "";
      for (let i = 0; i < text.length; i += 1) {
        if (i < lockedCount || text[i] === " ") {
          out += text[i];
        } else {
          out += GLYPHS[(i * 7 + frame * 3) % GLYPHS.length];
        }
      }
      setDisplay(out);
      if (frame >= totalFrames) {
        window.clearInterval(timer);
        setDisplay(text);
      }
    }, 24);

    return () => window.clearInterval(timer);
  }, [text]);

  return <span className={className}>{display}</span>;
}
