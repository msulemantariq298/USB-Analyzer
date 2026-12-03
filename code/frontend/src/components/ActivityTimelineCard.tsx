import {
  CategoryScale,
  Chart,
  type ChartConfiguration,
  Tooltip as ChartTooltip,
  Filler,
  LineController,
  LineElement,
  LinearScale,
  PointElement,
} from "chart.js";
import { useEffect, useLayoutEffect, useRef } from "react";
import type { ActivityAnalyticsResponse, ActivityTimeRange } from "../types/api";

Chart.register(
  LineController,
  LineElement,
  PointElement,
  LinearScale,
  CategoryScale,
  Filler,
  ChartTooltip,
);

interface ActivityTimelineCardProps {
  analytics: ActivityAnalyticsResponse | null;
  activeRange: ActivityTimeRange;
  onRangeChange: (range: ActivityTimeRange) => void;
}

const RANGES: ActivityTimeRange[] = ["1h", "24h", "7d", "30d"];

export function ActivityTimelineCard({
  analytics,
  activeRange,
  onRangeChange,
}: ActivityTimelineCardProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const chartRef = useRef<Chart<"line", number[], string> | null>(null);
  const switcherRef = useRef<HTMLFieldSetElement>(null);
  const gliderRef = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const config: ChartConfiguration<"line", number[], string> = {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "Events",
            data: [],
            borderColor: "#1D422E",
            borderWidth: 2,
            backgroundColor: "rgba(29, 66, 46, 0.10)",
            fill: true,
            tension: 0.25,
            pointBackgroundColor: "#FFFFFF",
            pointBorderColor: "#1D422E",
            pointBorderWidth: 2,
            pointRadius: 3,
            pointHoverRadius: 5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: {
            ticks: {
              color: "#65726B",
              font: { family: "Montserrat", size: 10.5, weight: 500 },
            },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: {
              color: "#65726B",
              precision: 0,
              font: { family: "Montserrat", size: 10.5, weight: 500 },
            },
            grid: { color: "rgba(29, 66, 46, 0.08)" },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: "#16231C",
            titleFont: { family: "Montserrat", size: 11, weight: 700 },
            bodyFont: { family: "Montserrat", size: 11, weight: 500 },
            padding: 8,
            displayColors: false,
          },
        },
      },
    };

    const chart = new Chart(canvas, config);
    chartRef.current = chart;
    return () => {
      chart.destroy();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    const dataset = chart?.data.datasets[0];
    if (!chart || !dataset || !analytics) return;
    chart.data.labels = analytics.labels;
    dataset.data = analytics.data;
    chart.update();
  }, [analytics]);

  useLayoutEffect(() => {
    const syncGlider = () => {
      const container = switcherRef.current;
      const glider = gliderRef.current;
      if (!container || !glider) return;
      const activeBtn = container.querySelector<HTMLButtonElement>(`[data-range="${activeRange}"]`);
      if (!activeBtn || activeBtn.offsetWidth === 0) {
        glider.style.opacity = "0";
        return;
      }
      glider.style.opacity = "1";
      glider.style.width = `${activeBtn.offsetWidth}px`;
      glider.style.transform = `translateX(${activeBtn.offsetLeft}px)`;
    };
    syncGlider();
    window.addEventListener("resize", syncGlider);
    return () => window.removeEventListener("resize", syncGlider);
  }, [activeRange]);

  return (
    <section className="console-band analytics-split-band" id="section-analytics">
      <div className="band-header">
        <div className="band-title-group">
          <h2 className="band-title">Activity Timeline</h2>
          <p className="band-subtitle">USB event cadence &amp; threat spikes.</p>
        </div>

        <fieldset
          ref={switcherRef}
          className="time-range-switcher has-glider"
          aria-label="Analytics time range"
        >
          <legend className="visually-hidden">Analytics time range</legend>
          <span ref={gliderRef} className="seg-glider" aria-hidden="true" />
          {RANGES.map((range) => (
            <button
              key={range}
              type="button"
              data-range={range}
              className={`btn-time-range ${activeRange === range ? "active" : ""}`.trim()}
              aria-pressed={activeRange === range}
              onClick={() => onRangeChange(range)}
            >
              {range}
            </button>
          ))}
        </fieldset>
      </div>

      <div className="analytics-card-body">
        <div className="analytics-chart-container">
          <canvas
            ref={canvasRef}
            id="activity-chart"
            aria-label="USB Activity Intelligence Chart"
          />
        </div>

        <div className="analytics-stats-row">
          <div className="stat-item">
            <span className="stat-label-text">Events</span>
            <span className="stat-big-val tabular-num" id="analytics-total-events">
              {analytics?.total_events ?? 0}
            </span>
          </div>
          <div className="stat-item">
            <span className="stat-label-text">Alerts</span>
            <span
              className="stat-big-val stat-danger-val tabular-num"
              id="analytics-suspicious-events"
            >
              {analytics?.suspicious_events ?? 0}
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
