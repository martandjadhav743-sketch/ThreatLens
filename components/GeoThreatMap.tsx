"use client";

import "leaflet/dist/leaflet.css";
import { CircleMarker, MapContainer, Popup, TileLayer } from "react-leaflet";

const LOCATIONS = [
  { country: "United States", lat: 38.0, lng: -97.0 },
  { country: "Brazil", lat: -14.2, lng: -51.9 },
  { country: "United Kingdom", lat: 54.0, lng: -2.0 },
  { country: "Germany", lat: 51.2, lng: 10.4 },
  { country: "India", lat: 22.0, lng: 79.0 },
  { country: "Singapore", lat: 1.35, lng: 103.8 },
  { country: "Japan", lat: 36.2, lng: 138.3 },
  { country: "Australia", lat: -25.3, lng: 133.8 },
];

function hash(value: string) {
  let total = 0;
  for (let index = 0; index < value.length; index += 1) {
    total = (total * 31 + value.charCodeAt(index)) % 100000;
  }
  return total;
}

export default function GeoThreatMap({ ips }: { ips: string[] }) {
  const counts = new Map<string, number>();
  for (const ip of ips) {
    const location = LOCATIONS[hash(ip) % LOCATIONS.length];
    counts.set(location.country, (counts.get(location.country) ?? 0) + 1);
  }

  const points = LOCATIONS.map((location) => ({
    ...location,
    count: counts.get(location.country) ?? 0,
  }));

  return (
    <div className="h-96 w-full overflow-hidden rounded border border-border">
      <MapContainer
        center={[20, 10]}
        zoom={2}
        minZoom={2}
        scrollWheelZoom={false}
        style={{ height: "100%", width: "100%", background: "#0b1118" }}
      >
        <TileLayer
          attribution="&copy; OpenStreetMap contributors"
          url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"
        />
        {points.map((point) => (
          <CircleMarker
            key={point.country}
            center={[point.lat, point.lng]}
            radius={Math.min(8 + point.count * 3, 28)}
            pathOptions={{
              color: "#f97316",
              fillColor: "#f97316",
              fillOpacity: point.count > 0 ? 0.55 : 0.15,
              weight: 1,
            }}
          >
            <Popup>
              <strong>{point.country}</strong>
              <br />
              {point.count} simulated IP indicator{point.count === 1 ? "" : "s"}
            </Popup>
          </CircleMarker>
        ))}
      </MapContainer>
    </div>
  );
}