"""Build identity. One single entry point, no runtime dependencies (F03)."""

VERSION = "0.2.0"

# Honest User-Agent (R4): upstream operators must be able to recognise and
# throttle us. Never impersonate a browser.
USER_AGENT = f"dlx/{VERSION} (content-addressed fetch client)"
