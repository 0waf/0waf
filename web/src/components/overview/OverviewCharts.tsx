import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { ChartBucketRow, ChartSeries } from '../../lib/overviewPresentation';
import {
  axisLabelIndices,
  formatNumberCompact,
  formatSharePercent,
  niceChartScale,
} from '../../lib/overviewPresentation';
import { formatNumber } from '../../lib/format';

export interface MiniSegment {
  key: string;
  label: string;
  value: number;
  color: string;
}

export function MiniSegmentedBar({
  segments,
  ariaLabel,
}: {
  segments: MiniSegment[];
  ariaLabel?: string;
}) {
  const total = segments.reduce((sum, segment) => sum + Math.max(0, segment.value), 0);
  return (
    <div className="mini-seg" aria-hidden={ariaLabel ? undefined : true} aria-label={ariaLabel} role={ariaLabel ? 'img' : undefined}>
      {total > 0 && segments.map((segment) => {
        const width = segment.value > 0 ? `${(segment.value / total) * 100}%` : '0%';
        return (
          <span
            key={segment.key}
            className="mini-seg-piece"
            style={{ width, background: segment.color }}
            title={`${segment.label}：${formatNumber(segment.value)}`}
          />
        );
      })}
    </div>
  );
}

export function SegmentedBar({
  segments,
  ariaLabel,
}: {
  segments: MiniSegment[];
  ariaLabel: string;
}) {
  const total = segments.reduce((sum, segment) => sum + Math.max(0, segment.value), 0);
  return (
    <div className="segmented-bar" role="img" aria-label={ariaLabel}>
      {total > 0 && segments.map((segment) => {
        const width = segment.value > 0 ? `${(segment.value / total) * 100}%` : '0%';
        return (
          <span
            key={segment.key}
            className="segmented-bar-piece"
            style={{ width, background: segment.color }}
            title={`${segment.label}：${formatNumber(segment.value)}`}
          />
        );
      })}
    </div>
  );
}

export function StackedBarChart({
  rows,
  series,
  ariaLabel,
  tableCaption,
  emptyMessage,
  footnote,
  showSamples = false,
}: {
  rows: ChartBucketRow[];
  series: ReadonlyArray<ChartSeries>;
  ariaLabel: string;
  tableCaption: string;
  emptyMessage: string;
  footnote?: ReactNode;
  showSamples?: boolean;
}) {
  const [showTable, setShowTable] = useState(false);
  const maxValue = rows.reduce((max, row) => row.hasData ? Math.max(max, row.total) : max, 0);
  const scale = niceChartScale(maxValue);
  const labelIndices = new Set(axisLabelIndices(rows.length));

  if (rows.length === 0 || scale.max <= 0) {
    return (
      <div className="chart-wrap">
        <div className="chart-empty">{emptyMessage}</div>
        {footnote && <div className="chart-note">{footnote}</div>}
      </div>
    );
  }

  const seriesTotals = new Map<string, number>();
  for (const item of series) {
    seriesTotals.set(
      item.key,
      rows.reduce((sum, row) => sum + (row.hasData ? row[item.key] : 0), 0),
    );
  }

  return (
    <div className="chart-wrap">
      <figure className="trend-figure">
        <div className="trend-legend" aria-label="图例">
          {series.map((item) => (
            <span className="trend-legend-item" key={item.key}>
              <i style={{ background: item.color }} aria-hidden="true" />
              {item.label}
              <strong>{formatNumber(seriesTotals.get(item.key) ?? 0)}</strong>
            </span>
          ))}
        </div>
        <p className="sr-only">{ariaLabel}</p>
        <div className="trend-plot">
          <div className="trend-y-axis" aria-hidden="true">
            {scale.ticks.slice().reverse().map((tick) => (
              <span key={tick}>{formatNumberCompact(tick)}</span>
            ))}
          </div>
          <div className="trend-body">
            <div className="trend-grid" aria-hidden="true">
              {scale.ticks.map((tick) => (
                <span
                  key={tick}
                  style={{ bottom: `${scale.max > 0 ? (tick / scale.max) * 100 : 0}%` }}
                />
              ))}
            </div>
            <div className="trend-bars">
              {rows.map((row, index) => {
                const axisLabel = row.axisLabel;
                const heightPct = scale.max > 0 && row.hasData
                  ? Math.max(1, (row.total / scale.max) * 100)
                  : 0;
                const aria = row.hasData
                  ? `${row.fullLabel}：共 ${formatNumber(row.total)}，已阻断 ${formatNumber(row.blocked)}，仅观察 ${formatNumber(row.observed)}，${series[2]?.label ?? '已允许'} ${formatNumber(row.allowed)}`
                  : `${row.fullLabel}：无采样数据`;
                const content = row.hasData ? (
                  <>
                    <div className="trend-bar" style={{ height: `${heightPct}%` }}>
                      {series.map((item) => {
                        const value = row[item.key];
                        if (value <= 0) return null;
                        const segmentHeight = row.total > 0 ? (value / row.total) * 100 : 0;
                        return (
                          <span
                            key={item.key}
                            className="trend-seg"
                            style={{ height: `${segmentHeight}%`, background: item.color }}
                          />
                        );
                      })}
                    </div>
                    <span className="trend-tooltip" role="presentation">
                      <strong>{row.fullLabel}</strong>
                      <span>合计 {formatNumber(row.total)}</span>
                      {series.map((item) => (
                        <span key={item.key}>
                          {item.label} {formatNumber(row[item.key])}
                        </span>
                      ))}
                      {showSamples && row.samples !== null && (
                        <span>采样 {formatNumber(row.samples)} 次</span>
                      )}
                    </span>
                  </>
                ) : (
                  <>
                    <span className="trend-gap" aria-hidden="true" />
                    <span className="trend-tooltip" role="presentation">
                      <strong>{row.fullLabel}</strong>
                      <span>该时段无采样</span>
                    </span>
                  </>
                );
                return (
                  <div className="trend-col" key={row.key}>
                    {row.hasData && row.linkTo ? (
                      <Link
                        className="trend-col-link"
                        to={row.linkTo}
                        aria-label={`${aria}。查看该时段攻击日志`}
                      >
                        {content}
                      </Link>
                    ) : (
                      <span className="trend-col-static" aria-label={aria}>
                        {content}
                      </span>
                    )}
                    <span className="trend-x-label" aria-hidden="true">
                      {labelIndices.has(index) ? axisLabel : ''}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
        <figcaption className="chart-note">{footnote}</figcaption>
      </figure>
      <div className="chart-table-controls">
        <button
          type="button"
          className="button small ghost"
          aria-expanded={showTable}
          onClick={() => setShowTable((value) => !value)}
        >
          {showTable ? '收起数据表' : '查看数据表'}
        </button>
        {showTable && (
          <div className="table-scroll" role="region" aria-label={tableCaption} tabIndex={0}>
            <table className="data-table compact-table">
              <caption className="sr-only">{tableCaption}</caption>
              <thead>
                <tr>
                  <th scope="col">时间</th>
                  {series.map((item) => <th scope="col" key={item.key}>{item.label}</th>)}
                  <th scope="col">合计</th>
                  {showSamples && <th scope="col">采样</th>}
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.key}>
                    <td>
                      {row.hasData && row.linkTo ? (
                        <Link to={row.linkTo}>{row.fullLabel}</Link>
                      ) : row.fullLabel}
                    </td>
                    {series.map((item) => (
                      <td key={item.key}>{row.hasData ? formatNumber(row[item.key]) : '—'}</td>
                    ))}
                    <td>{row.hasData ? formatNumber(row.total) : '—'}</td>
                    {showSamples && (
                      <td>{row.samples !== null && row.samples > 0 ? `${formatNumber(row.samples)} 次` : '无采样'}</td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export interface DonutSegment {
  key: string;
  label: string;
  value: number;
  color: string;
  to?: string;
}

export function DonutChart({
  segments,
  total,
  centerLabel,
  ariaLabel,
}: {
  segments: DonutSegment[];
  total: number;
  centerLabel: string;
  ariaLabel: string;
}) {
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;
  const visible = segments.filter((segment) => segment.value > 0);
  return (
    <div className="donut-layout">
      <svg
        className="donut-chart"
        viewBox="0 0 120 120"
        role="img"
        aria-label={ariaLabel}
      >
        <circle
          cx="60"
          cy="60"
          r={radius}
          fill="none"
          stroke="var(--chart-track)"
          strokeWidth="12"
        />
        {total > 0 && visible.map((segment) => {
          const fraction = segment.value / total;
          const dash = fraction * circumference;
          const dashOffset = -offset;
          offset += dash;
          return (
            <circle
              key={segment.key}
              cx="60"
              cy="60"
              r={radius}
              fill="none"
              stroke={segment.color}
              strokeWidth="12"
              strokeDasharray={`${dash} ${circumference - dash}`}
              strokeDashoffset={dashOffset}
              transform="rotate(-90 60 60)"
            />
          );
        })}
        <text x="60" y="57" textAnchor="middle" className="donut-number">
          {total > 0 ? formatNumberCompact(total) : '—'}
        </text>
        <text x="60" y="72" textAnchor="middle" className="donut-label">
          {centerLabel}
        </text>
      </svg>
      <ul className="donut-legend">
        {segments.map((segment) => {
          const body = (
            <>
              <span className="donut-dot" style={{ background: segment.color }} aria-hidden="true" />
              <span className="donut-legend-name">{segment.label}</span>
              <span className="donut-legend-value">
                {formatNumber(segment.value)}
                <small>{total > 0 ? formatSharePercent(segment.value, total) : '—'}</small>
              </span>
            </>
          );
          return (
            <li key={segment.key}>
              {segment.to && segment.value > 0 ? (
                <Link className="donut-legend-row" to={segment.to}>{body}</Link>
              ) : (
                <div className="donut-legend-row">{body}</div>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export interface HorizontalBarItem {
  key: string;
  label: string;
  count: number;
  to?: string;
  share?: number;
}

export function HorizontalBarList({
  items,
  total,
  widthMode = 'relative',
  emptyMessage,
  ariaLabel,
}: {
  items: HorizontalBarItem[];
  total?: number;
  widthMode?: 'relative' | 'share';
  emptyMessage: string;
  ariaLabel: string;
}) {
  if (items.length === 0) {
    return <div className="empty-inline">{emptyMessage}</div>;
  }
  const maxCount = items.reduce((max, item) => Math.max(max, item.count), 0);
  return (
    <ol className="hbar-list" aria-label={ariaLabel}>
      {items.map((item) => {
        let width = 0;
        if (widthMode === 'share') {
          const share = item.share ?? (total && total > 0 ? item.count / total : 0);
          width = Math.min(100, Math.max(0, share * 100));
        } else {
          width = maxCount > 0 ? (item.count / maxCount) * 100 : 0;
        }
        if (item.count > 0 && width < 1) width = 1;
        const shareText = total !== undefined && total > 0
          ? formatSharePercent(item.count, total)
          : null;
        const row = (
          <>
            <span className="hbar-label" title={item.label}>{item.label}</span>
            <span className="hbar-track" aria-hidden="true">
              <span className="hbar-fill" style={{ width: `${width}%` }} />
            </span>
            <span className="hbar-value">
              {formatNumber(item.count)}
              {shareText && <small>{shareText}</small>}
            </span>
          </>
        );
        return (
          <li key={item.key}>
            {item.to && item.key !== '__other__' ? (
              <Link className="hbar-row" to={item.to}>{row}</Link>
            ) : (
              <div className="hbar-row">{row}</div>
            )}
          </li>
        );
      })}
    </ol>
  );
}
