"use client";

import { useEffect, type ReactNode } from "react";
import { motion, MotionConfig } from "framer-motion";

const EASE_OUT: [number, number, number, number] = [0.16, 1, 0.3, 1];

export function MotionShell({ children }: { children: ReactNode }) {
  // Generate Ribbon's 160px subtle nocturnal film grain tile once on mount
  useEffect(() => {
    try {
      const size = 160;
      const canvas = document.createElement("canvas");
      canvas.width = size;
      canvas.height = size;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      const img = ctx.createImageData(size, size);
      for (let i = 0; i < img.data.length; i += 4) {
        const v = 110 + Math.floor(Math.random() * 44);
        img.data[i] = v;
        img.data[i + 1] = v;
        img.data[i + 2] = v;
        img.data[i + 3] = 28;
      }
      ctx.putImageData(img, 0, 0);
      document.documentElement.style.setProperty(
        "--grain",
        `url(${canvas.toDataURL("image/png")})`
      );
    } catch {
      // Graceful fallback: no grain texture
    }
  }, []);

  return <MotionConfig reducedMotion="user">{children}</MotionConfig>;
}

interface ScrollRevealProps {
  children: ReactNode;
  className?: string;
  delay?: number;
  y?: number;
}

export function ScrollReveal({
  children,
  className,
  delay = 0,
  y = 24,
}: ScrollRevealProps) {
  return (
    <motion.div
      className={className}
      initial={{ opacity: 0, y }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.14 }}
      transition={{ duration: 0.6, delay, ease: EASE_OUT }}
    >
      {children}
    </motion.div>
  );
}
