# ADR-0005: Configurable Map Tile Provider & Offline Protomaps Plan

- **Status:** Accepted (Phase 0 Draft)
- **Date:** 2026-12-29

## Context

OpenStreetMap's public tile servers (`tile.openstreetmap.org`) forbid bulk downloading, scraping, and offline caching, and may block heavy or disaster-response traffic without notice. Disaster control rooms also face degraded or lost internet.

## Decision

- Make the Leaflet tile provider URL and attribution string **strictly configurable via environment variables** (never hard-coded to `tile.openstreetmap.org` in production). Include required *"© OpenStreetMap contributors"* attribution.
- For local dev, use light normal browsing against a permitted provider or synthetic grid/blank basemap with zero bulk pre-fetching.
- **Post-24h Roadmap:** Self-host a regional OSM extract compiled as a single **Protomaps `.pmtiles`** archive (ODbL-compliant with attribution), served locally or from object storage via HTTP Range requests for 100% offline control-room operation. Also evaluate Canvas rendering / `Supercluster` (or MapLibre GL JS) for 100,000-marker scale.

## Trade-offs

- Configurable tiles add one env variable now while preventing policy violations and enabling offline disaster deployments later.
