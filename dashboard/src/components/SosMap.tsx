import { useEffect, useRef, useState } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { SOS_TYPE_LABELS } from "../triage/rules.ts";
import type { PriorityAssessment, PriorityTier, SosIncident } from "../types.ts";

interface MapItem {
  incident: SosIncident;
  priority: PriorityAssessment;
}

interface SosMapProps {
  items: MapItem[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}

const TIER_COLORS: Record<PriorityTier, string> = {
  CRITICAL: "#b71c1c",
  HIGH: "#e65100",
  MEDIUM: "#1565c0",
  LOW: "#2e7d32",
};

const DEFAULT_TILE_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png";
const DEFAULT_ATTRIBUTION = "© OpenStreetMap contributors";

function buildSafePopupNode(item: MapItem): HTMLElement {
  const wrap = document.createElement("div");
  wrap.className = "popup-content";

  const title = document.createElement("strong");
  const p = item.incident.payload;
  const typeLabel = p ? (SOS_TYPE_LABELS[p.sosTypeCode] ?? "Other") : "Locked SOS";
  title.textContent = `[${item.priority.tier}] ${typeLabel}`;
  wrap.appendChild(title);

  if (p) {
    const meta = document.createElement("div");
    meta.textContent = `${p.headcount} ${p.headcount === 1 ? "person" : "people"} • seq #${item.incident.meta.server_seq}`;
    wrap.appendChild(meta);

    if (p.text) {
      const text = document.createElement("div");
      text.className = "popup-note";
      text.textContent = p.text; // textContent ONLY — hostile input can never execute HTML/JS!
      wrap.appendChild(text);
    }
    if (p.location) {
      const loc = document.createElement("div");
      loc.className = "popup-meta";
      loc.textContent = `±${p.location.accuracyM} m • fix age ${p.location.ageSec}s`;
      wrap.appendChild(loc);
    }
  }
  return wrap;
}

export function SosMap({ items, selectedId, onSelect }: SosMapProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<L.Map | null>(null);
  const layerRef = useRef<L.LayerGroup | null>(null);
  const [tileError, setTileError] = useState(false);

  const tileUrl = (import.meta.env.VITE_TILE_URL as string | undefined) || DEFAULT_TILE_URL;
  const attribution =
    (import.meta.env.VITE_TILE_ATTRIBUTION as string | undefined) || DEFAULT_ATTRIBUTION;

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;
    const map = L.map(containerRef.current, {
      center: [20.5937, 78.9629],
      zoom: 5,
      preferCanvas: true,
    });
    const tiles = L.tileLayer(tileUrl, {
      attribution,
      maxZoom: 19,
      // Respect OSM tile usage policy: load only visible viewport tiles.
      updateWhenIdle: true,
    });
    tiles.on("tileerror", () => setTileError(true));
    tiles.on("load", () => setTileError(false));
    tiles.addTo(map);

    layerRef.current = L.layerGroup().addTo(map);
    mapRef.current = map;

    return () => {
      map.remove();
      mapRef.current = null;
      layerRef.current = null;
    };
  }, [tileUrl, attribution]);

  useEffect(() => {
    const map = mapRef.current;
    const layer = layerRef.current;
    if (!map || !layer) return;

    layer.clearLayers();
    const withGps = items.filter((i) => i.incident.payload?.location);
    const bounds: L.LatLngExpression[] = [];

    for (const item of withGps) {
      const loc = item.incident.payload!.location!;
      const latLng: L.LatLngExpression = [loc.lat, loc.lon];
      bounds.push(latLng);

      const isSelected = item.incident.meta.id === selectedId;
      const color = TIER_COLORS[item.priority.tier];

      const marker = L.circleMarker(latLng, {
        radius: isSelected ? 12 : 9,
        color: isSelected ? "#111" : "#fff",
        weight: isSelected ? 3 : 2,
        fillColor: color,
        fillOpacity: 0.88,
      });
      marker.bindPopup(buildSafePopupNode(item));
      marker.on("click", () => onSelect(item.incident.meta.id));
      marker.addTo(layer);

      if (isSelected && loc.accuracyM > 0) {
        L.circle(latLng, {
          radius: loc.accuracyM,
          color,
          weight: 1,
          fillOpacity: 0.08,
        }).addTo(layer);
      }
    }

    if (selectedId) {
      const target = withGps.find((i) => i.incident.meta.id === selectedId);
      if (target?.incident.payload?.location) {
        const { lat, lon } = target.incident.payload.location;
        map.panTo([lat, lon]);
      }
    } else if (bounds.length === 1) {
      map.setView(bounds[0], 13);
    } else if (bounds.length > 1) {
      map.fitBounds(L.latLngBounds(bounds), { padding: [36, 36], maxZoom: 14 });
    }
  }, [items, selectedId, onSelect]);

  const gpsCount = items.filter((i) => i.incident.payload?.location).length;
  const noGpsCount = items.length - gpsCount;

  return (
    <div className="map-shell card">
      <div className="map-header">
        <strong>Incident Map ({gpsCount} plotted{noGpsCount > 0 ? `, ${noGpsCount} without GPS` : ""})</strong>
        <span className="tiny muted">Tile provider configurable via VITE_TILE_URL</span>
      </div>
      {tileError && (
        <div className="notice-box tiny">
          Map tiles could not load (offline or blocked). Coordinates and markers still plot below;
          configure a local tile server for offline maps (PMTiles is Roadmap R3).
        </div>
      )}
      <div ref={containerRef} className="leaflet-container-box" aria-label="SOS incident map" />
    </div>
  );
}
