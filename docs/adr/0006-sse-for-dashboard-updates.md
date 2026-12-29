# ADR-0006: Server-Sent Events (SSE) for Live Dashboard Updates

- **Status:** Accepted (Phase 0 Draft)
- **Date:** 2026-12-29

## Context

The dashboard needs live push notifications when new encrypted `SOSFrame` batches or status updates arrive at the backend. Options are **WebSocket** vs **Server-Sent Events (SSE)** vs short polling.

## Decision

Choose **Server-Sent Events (SSE)** over HTTPS.
- Data flow is strictly **server → dashboard**; all staff writes (`ALERT` publish, status changes, later team assignment) go over normal CSRF-protected REST endpoints.
- Native browser `EventSource` reconnects automatically using `Last-Event-ID` aligned with our Postgres cursor sequence.
- Works naturally with `HttpOnly`, `Secure`, `SameSite=Strict` cookies and standard HTTP/2 proxies/CDNs without WebSocket upgrade edge cases.
- **Post-24h Roadmap:** Back SSE fan-out across stateless API instances with Redis pub/sub.

## Trade-offs

- Unidirectional (intentional) and older HTTP/1.1 connections limit concurrent tabs per origin (solved by HTTP/2 in deployment).
