const REPO = "https://github.com/d41sys/penta";
const VERSION = "0.1.0";

/** The release the site offers. Change VERSION after a new one is published. */
export const RELEASE = {
  version: VERSION,
  dmg: `${REPO}/releases/download/v${VERSION}/penta-desktop-macos-arm64.dmg`,
  notes: `${REPO}/releases/tag/v${VERSION}`,
  install: `${REPO}#install`,
} as const;
