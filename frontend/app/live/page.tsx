"use client";

import { useEffect, useState } from "react";
import LiveMap from "@/components/LiveMap";
import { getLiveBundle, type LiveBundle } from "@/lib/api";

const emptyData: LiveBundle = {
  sources: [],
  hotspots: [],
  signals: [],
  window: "1h",
  unit: "share_percent",
  legend: "Larger points mean a bigger share of observed attack traffic toward that country. Brighter points were observed more recently. Radar reports its top target locations only, so the map shows those countries rather than every country.",
  demo_data: false,
};

export default function LivePage() {
  const [initialData, setInitialData] = useState(emptyData);
  useEffect(() => {
    let active = true;
    void getLiveBundle()
      .then((data) => { if (active) setInitialData(data); })
      .catch(() => undefined);
    return () => { active = false; };
  }, []);
  return <LiveMap initialData={initialData} />;
}
